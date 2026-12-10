"""Direct native, single non-module leaf production from an observed failed Lake setup."""
from __future__ import annotations

from contextlib import closing, contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time

import fresh_artifact as fresh
import theorem_tree_leaf as leaf
import build_evidence_io as native_io
import build_intent_policy as intent
import build_records as requests
import direct_native_evidence as publication_evidence
import legacy_native_evidence as legacy_evidence
import legacy_native_protocol as legacy_protocol
import owned_native_records as native_records
from core import DEFAULT_BUILD_TIMEOUT_S

import scoped_native_runtime as runtime_sources
import scoped_paid_l4_context as paid_l4
from scoped_paid_l4_context import FiniteL4Maps as _PaidL4Maps, FiniteBorrowedInputs as _BorrowedPaidInputs
import native_artifact_map as artifact_maps
import native_paid_map as paid_maps
import bounded_paid_input_batch_r122 as batch_provider
import strict_evidence_io as strict_io
from native_grant_evidence import (
    _atomic_claim_evidence,
    _creates_native_task,
    _grant_owner,
    _native_task_admission,
    _other_task_creator,
    _recovered_task_ledger,
    _science_applies,
    _science_event_ref,
    _science_grant_owner,
    _science_interval,
    _science_is_task,
    _science_live_binding,
    _science_need,
    _science_registration_api,
    _science_registration_event,
    _science_request,
    grant_owner,
)
import ordinary_module_evidence
from native_task_evidence import prior_native
import native_parent_catalog
from native_parent_catalog import derived as _derived, refused_reader as _received_original_reader
from native_module_contract import (
    AFTER,
    B1,
    B2,
    BEFORE,
    EVIDENCE,
    KIND,
    MODULE,
    OPTIONS,
    PARENTS,
    RESERVE_RC,
    SETUP,
    SOURCE,
    TAG,
    TARGET,
    _module,
    _output,
    _setup_map,
    _setup_path,
    _stage,
    command,
    need,
    selected,
    verify_setup,
)
from native_grant_evidence import check_lock
import native_subject_registry as guard
import native_task_evidence as task_evidence









import build_resources as _static_build_resources
import native_parent_catalog as _static_native_parent_catalog
import native_publication_state as _static_native_publication_state
import performance_resource_scheduling_r122 as _static_performance_resource_scheduling_r122

def source_digest(target,root=None):
    spec = _derived(target,root)
    return spec.digest if spec is not None else SOURCE




def target_check(root, target):
    try:
        spec = _derived(target,root)
        if spec is not None:

            root = Path(root).resolve()
            parent_source(root,spec)
            return True,"",target,root/target
        root = Path(root).resolve()
        raw, binding = leaf.file_bytes(root, root / TARGET, retain=True, limit=leaf.MAX_SOURCE_BYTES)
        need(binding["sha256"] == SOURCE, "B1_SOURCE_CHANGED")
        imports = [line for line in raw.decode("utf-8-sig").splitlines() if line.startswith("import ")]
        need(imports == ["import " + n for n in PARENTS], "SOURCE_IMPORTS")
        return True, "", target, root / TARGET
    except (ValueError, OSError) as exc:
        return False, str(exc), "", None


def _protected(root, relative, digest):
    parent_file_bytes = _static_native_publication_state.parent_file_bytes
    raw, binding = parent_file_bytes(root, root / relative, retain=True, limit=leaf.MAX_JSON_BYTES)
    need(binding["sha256"] == digest, "FROZEN_INPUT:" + str(relative))
    return leaf.strict_json(raw), binding










def _original_jobs(root, conn):
    records = []
    for bid, kind, target, state, rc, event_type in (
            (B1, "LEAN_FILE", TARGET, "DONE", 0, "BUILD_PASS"),
            (B2, "LAKE_MODULE", MODULE, "FAILED", RESERVE_RC, "PROGRESS")):
        row = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        need(row is not None and row["validated_target"] == target and row["build_kind"] == kind
             and row["state"] == state and type(row["exit_code"]) is int and row["exit_code"] == rc
             and row["tokens"] == 0 and row["source_fingerprint"] == SOURCE
             and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
             and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
             and not requests._execution_guard_request_provenance(conn, root, row), "PREDECESSOR")
        events = conn.execute("SELECT * FROM events WHERE build_id=? AND event_type=?", (bid, event_type)).fetchall()
        if bid == B2:
            events = [e for e in events if leaf.strict_json(e["payload"].encode()).get("kind")
                      == "ORDINARY_V2_INCOMPLETE_RESOURCE_FAILURE_SETTLED"]
        need(len(events) == 1, "PREDECESSOR_EVENT")
        event = events[0]
        data = leaf.strict_json(event["payload"].encode())
        need(event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"], "PREDECESSOR_EVENT_OWNER")
        waitpath = ".coord/build_exit/" + bid + ".ordinary.wait.json"
        raw, wait = leaf.file_bytes(root, root / waitpath, retain=True, limit=65536)
        actual = leaf.strict_json(raw)
        need(actual["basis"] == "ORIGINAL_POPEN_WAIT" and type(actual["actual_child_exit_code"]) is int
             and actual["actual_child_exit_code"] == rc, "PREDECESSOR_WAIT")
        if bid == B1:
            passed = legacy_evidence.observe_standard_terminal(root, row, rc)
            need(passed["terminal"] and passed["resource_quiescence_qualified"] and passed["original_wait"] == wait
                 and data.get("ordinary_lean_original_wait") == wait and data.get("actual_process_exit_code") == 0,
                 "ORIGINAL_B1_PASS")
        else:
            need(data["original_wait"] == wait and data["actual_process_exit_code"] == rc
                 and data["build_pass_issued"] is False and data["resource_lock_released"] is True
                 and data["original_head_wait_observed"] is True, "ORIGINAL_B2_FAILURE")
        records.append({"build_id": bid, "source": SOURCE, "wait": wait,
                        "source_owner": grant_owner(root,conn,row,direct_output=False),
                        "event_id": event["event_id"], "event_sha256": fresh.canonical_hash(dict(event))})
    return records


def preflight(root, kind, target):
    resources = _static_build_resources
    if selected(kind, target):
        ok, reason, _, _ = target_check(root, target)
        if not ok:
            return {"allowed": False, "reason": reason}
        # This job uses the same resource-owner path as a single native source.
        result = resources.preflight(root, "LEAN_FILE", target)
        return dict(result, build_kind=kind, recipe=TAG)
    return resources.preflight(root, kind, target)


def trusted_inputs(root, target=TARGET):
    root = Path(root).resolve()
    spec = _derived(target,root)
    if spec is not None:

        return parent_trusted_inputs(root,spec)
    good, reason, _, _ = target_check(root, TARGET)
    need(good, reason)
    before, before_ref = _protected(root, EVIDENCE + "/before_leaf_native_inputs01.json", BEFORE)
    after, after_ref = _protected(root, EVIDENCE + "/leaf_b2_failure_observations01.json", AFTER)
    setup_path = _setup_path(root, MODULE)
    setup, setup_ref = _protected(root, setup_path.relative_to(root), SETUP)
    need(after["actual_target_pieces"] == [setup_ref] and before["target"] == MODULE, "ORIGINAL_SETUP")
    parent_setup = {}
    for name in PARENTS:
        p = _setup_path(root, name)
        parent_setup[name], _ = _protected(root, p.relative_to(root),
                                           before["project_files"][p.relative_to(root).as_posix()]["sha256"])
    verify_setup(root, setup, parent_setup)
    tools = leaf.toolchain(root)
    baseline = {}
    for section in ("project_files", "direct_external_resolved_files", "exact_root_tools_and_lock"):
        for key, item in before[section].items():
            path = root / item["path"]
            parent_file_bytes = _static_native_publication_state.parent_file_bytes
            observed = parent_file_bytes(root, path)[1]
            need(observed["sha256"] == item["sha256"] and observed["bytes"] == item["size"], "PREVIOUS_BYTES:" + key)
            baseline[key] = observed
    # These protected source snapshots used detached package revision IDs.
    manifest = leaf.strict_json(leaf.file_bytes(root, root/"lake-manifest.json", retain=True, limit=1<<20)[0])
    revisions = {m["name"]:m["rev"] for m in manifest["packages"] if m["type"]=="git"}
    need(len(revisions)==len(manifest["packages"]) and revisions==before["package_heads_and_lock"], "PACKAGE_LOCK")
    for package,revision in revisions.items():
        need(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*",package) is not None and re.fullmatch(r"[0-9a-f]{40}",revision),
             "PACKAGE_IDENTITY")
        head = root/".lake/packages"/package/".git/HEAD"
        need(fresh._read_regular(head,nonempty=True).decode("ascii").strip()==revision, "PACKAGE_HEAD:"+package)
    connpath = root / ".coord/state.sqlite"
    with closing(sqlite3.connect(connpath.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        jobs = _original_jobs(root, conn)
    return {"original_before": before_ref, "original_failure": after_ref, "setup": setup_ref,
            "original_jobs": jobs, "source_sha256": SOURCE, "toolchain": tools,
            "known_inputs_sha256": fresh.canonical_hash(baseline), "package_revisions":revisions}


_live_phase_guards = artifact_maps.R12.live_guards


@contextmanager
def _phase_guard_scope(guards):
    with _map_owner().phase_guard_scope(artifact_maps.R12, guards):
        yield


_paid_map_context = artifact_maps.R12.phase
_paid_independent_budget = artifact_maps.R12.budget


def _map_owner():
    need(paid_maps.checked_owner() is artifact_maps, "MAP_OWNER_SPLIT")
    need(_live_phase_guards is artifact_maps.R12.live_guards
         and _paid_map_context is artifact_maps.R12.phase
         and _paid_independent_budget is artifact_maps.R12.budget
         and _paid_l4_context is artifact_maps.R12.l4, "MAP_CONTEXT_SPLIT")
    return artifact_maps


_HISTORICAL_BATCH_PROVIDER = "8d3dabe2280ea41dd09b73f47493e104e8df2c6c466e5cca963d7a19c0e305d8"
_batch_module = None

def _paid_batch_provider():
    global _batch_module
    if _batch_module is None:
        path = Path(__file__).resolve().with_name("bounded_paid_input_batch_r122.py")
        raw, _ = leaf.file_bytes(path.parent, path, retain=True, limit=65536)
        need(hashlib.sha256(raw).hexdigest() == runtime_sources.pin(path.name), "BATCH_PROVIDER_BYTES")
        runtime_sources.require_current_reader(batch_provider, path, raw)
        need(batch_provider.READER is artifact_maps.R12.reader
             and batch_provider.CLIENT is artifact_maps.R12.client, "BATCH_PROVIDER_CONTEXT_SPLIT")
        need(batch_provider.paid_maps is paid_maps
             and batch_provider.SharedMaps is paid_maps.FiniteMaps,
             "BATCH_MAP_OWNER_ALIAS")
        paid_maps.checked_owner()
        _batch_module = batch_provider
    return _batch_module





def _paid_change_reader():
    return _map_owner().paid_change_reader()


def artifact_map_digest(root, setup_path, pinned_dir, *, reference=None, parent=None, parents=(),
                        library_stream=None):
    return _map_owner().artifact_map_digest(artifact_maps.R12, root, setup_path, pinned_dir,
        reference=reference, parent=parent, parents=parents, library_stream=library_stream)





def fingerprint(root, target):
    inputs = trusted_inputs(root,target)
    payload = {"class": "B2", "target": target, "argv": [TAG, target], "direct_inputs": inputs}
    return fresh.canonical_hash(payload), json.dumps(payload, ensure_ascii=False, sort_keys=True)


def fingerprint_bound(payload,root=None):
    try:
        spec = _derived(payload["target"],root)
        if spec is not None:
            parent = _static_native_parent_catalog
            return parent.fingerprint_bound(payload,spec,root)
        data = payload["direct_inputs"]
        return (set(payload) == {"class", "target", "argv", "direct_inputs"} and payload["class"] == "B2"
                and payload["target"] == TARGET and payload["argv"] == [TAG, TARGET]
                and data["source_sha256"] == SOURCE and data["setup"]["sha256"] == SETUP
                and data["original_before"]["sha256"] == BEFORE and data["original_failure"]["sha256"] == AFTER
                and [r["build_id"] for r in data["original_jobs"]] == [B1, B2]
                and data["toolchain"]["tools"]["lean"]["path"] and
                re.fullmatch(r"[a-f0-9]{64}", data["known_inputs_sha256"]) is not None)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def outputs_absent(root,target=TARGET):
    outputs = leaf.paths(root, "CHECK", _module(target))[1]
    for part, path in outputs.items():
        fresh._plain_path(path)
        if (target != TARGET or part != "setup.json"):
            need(not os.path.lexists(path), "TARGET_ALREADY_PRODUCED:" + part)
    return {key: p.relative_to(root).as_posix() for key, p in outputs.items() if target != TARGET or key != "setup.json"}
































verify_single_head = publication_evidence.verify_single_head




def _material_setup(root,target,inputs):
    if target == TARGET:
        parent_bound = _static_native_publication_state.parent_bound
        return parent_bound(root,inputs["setup"],retain=True,limit=leaf.MAX_JSON_BYTES)
    parent = _static_native_parent_catalog
    spec=_derived(target,root)
    if target in parent.ORIGINAL_MARKED_TARGETS:
        reader = parent.original_marked_reader()
        need(parent._known_reader_reference("original_marked_reader", inputs.get("original_marked_reader")), "ORIGINAL_MARKED_READER")
        reader.bound(root, spec, inputs, inputs["original_marked_reader"])
        parent.checked_union()
        return reader.setup(root, spec, inputs)
    if isinstance(spec, parent.LockedLibrarySubject):
        need(parent._known_reader_reference("library_reader", inputs.get("library_reader")), "LOCKED_LIBRARY_READER")
        reader = parent.fixed_reader()
        sealed = reader.bound(root, spec, inputs)
        graph = reader.graph(root, inputs)
        parent.checked_union()
        return reader.setup(root, sealed, graph)
    if isinstance(spec, parent.MultipleSubject):
        need(parent._known_reader_reference("union_reader", inputs["union_reader"]), "CHANGED_UNION_READER")
        if isinstance(spec, parent.FourParentSubject):
            need(parent._known_four_reader_references(inputs) and inputs["schema"] == parent.FOUR_SCHEMA,
                 "CHANGED_FOUR_PARENT_READER")
        raw, binding = parent.multiple_setup(root, spec, inputs["parents"])
        need(binding == inputs["derived_setup"], "DERIVED_SETUP_CHANGED")
        return raw
    if parent.marked_subject(spec):
        reader = parent.marked_reader()
        need(inputs.get("schema") == reader.SCHEMA and parent._known_reader_reference("marked_reader", inputs.get("marked_reader")) and
             inputs.get("marked_library") == reader.proof(), "MARKED_FACTOR_READER")
        reader.bound(spec, inputs["b1"], inputs["parent"], inputs["derived_setup"], inputs)
        parent.checked_union()
        return reader.setup(root, inputs["parent"])
    if parent.degree_subject(spec):
        reader = parent.degree_reader()
        need(inputs["schema"] == parent.DEGREE_SCHEMA and parent._known_reader_reference("degree_two_reader", inputs["degree_two_reader"])
             and inputs["derived_setup"] == reader.SETUP, "CHANGED_DEGREE_TWO_READER")
        reader.bound(spec, inputs["b1"], inputs["parent"], inputs["derived_setup"], inputs)
        parent.checked_union()
        return reader.setup(root, inputs["parent"])
    raw=parent.derive(root,spec,inputs["parent"])
    need(parent.setup_ref(raw)==inputs["derived_setup"],"DERIVED_SETUP_CHANGED")
    return raw


def _current_map(root, target, inputs, snapshot, pinned, *, initial=False, phase="consumer"):
    client = _batch_module.CLIENT.get() if _batch_module is not None else None
    if client is not None and phase in ("prepare", "finish"):
        result = client.request(phase, target, inputs, snapshot)
        if result is not None:
            return result
    return _map_owner().current_map(artifact_maps.R12, root, target, inputs, snapshot, pinned,
                                    initial=initial, phase=phase)









def validate_recorded(root, job, before_ref, output_ref, subject, wait, actual, *, require_output):
    """The original native head, income/receipt and resource evidence are validated by the ordinary owner."""
    target=job.get("validated_target",TARGET)
    module=_module(target)
    root, bid = Path(root).resolve(), job["build_id"]
    evidence, _ = leaf.paths(root,bid,module)
    need(before_ref["path"] == evidence["before"].relative_to(root).as_posix(), "BEFORE_PATH")
    before = leaf.strict_json(leaf.bound(root,before_ref,retain=True,limit=leaf.MAX_JSON_BYTES))
    need(before["schema"] == "SCOPED_LEAF_BEFORE_V1" and before["job"] == job and
         before["source"]["sha256"] == before["source_snapshot"]["sha256"] == source_digest(target,root) and
         before["source_snapshot"]["path"] == evidence["source"].relative_to(root).as_posix()
         and before["setup_snapshot"]["path"] == evidence["setup"].relative_to(root).as_posix()
         and before["setup_snapshot"]["sha256"] == (SETUP if target == TARGET else before["inputs"]["derived_setup"]["sha256"])
         and before["actual_command"] == command(root,bid,before["toolchain"],target), "BEFORE_SUBJECT")
    parent_bound = _static_native_publication_state.parent_bound; parent_file_bytes = _static_native_publication_state.parent_file_bytes
    leaf.bound(root, before["source_snapshot"])
    parent_bound(root, before["setup_snapshot"])
    original_wait = leaf.strict_json(leaf.bound(root,wait,retain=True,limit=65536))
    verify_single_head(before["single_native_head"],original_wait["supervisor_pid"])
    if not require_output:
        need(output_ref is None, "UNEXPECTED_FAILURE_OUTPUT")
        return {"binding":None,"current":False}
    need(type(actual) is int and actual == 0 and output_ref["path"] == evidence["output"].relative_to(root).as_posix(),
         "NATIVE_SUCCESS_OUTPUT")
    o = leaf.strict_json(leaf.bound(root,output_ref,retain=True,limit=leaf.MAX_JSON_BYTES))
    dst, stage = _output(root,module), _stage(root,bid,target)
    expected_stage = o["stage"]
    need(set(expected_stage)=={"path","bytes","sha256"} and expected_stage["path"]==stage.relative_to(root).as_posix()
         and type(expected_stage["bytes"]) is int and expected_stage["bytes"]>0
         and re.fullmatch(r"[a-f0-9]{64}",expected_stage["sha256"]) is not None, "STAGE_RECEIPT")
    # Preserve original physical terminal facts when a current dependency or artifact has drifted.
    try:
        current = before["source"] == leaf.file_bytes(root,root/target)[1] and native_parent_catalog.recorded_inputs_current(
            before["inputs"], trusted_inputs(root,target))
        current = current and parent_file_bytes(root,stage)[1]==expected_stage
        if os.path.lexists(dst):
            current = current and dst.is_file() and os.path.samefile(stage,dst) and parent_file_bytes(root,dst)[1] == o["output"]
    except (OSError,ValueError,KeyError,TypeError,sqlite3.Error):
        current = False
    need(o == {"schema":"SCOPED_LEAF_NATIVE_OUTPUT_V1","before":before_ref,"subject_sha256":subject,
               "build_id":bid,"module":module,"original_wait":wait,"source":before["source"],
               "source_snapshot":before["source_snapshot"],"setup_snapshot":before["setup_snapshot"],
               "output":dict(expected_stage,path=dst.relative_to(root).as_posix()),"stage":expected_stage,
               "artifact_map_before_and_after":before["artifact_map"],"grant":before["grant"]}
         and expected_stage["bytes"] > 0,"OUTPUT_ORIGINAL_BINDING")
    return {"binding":output_ref, "before":before_ref, "current":current, "origin_observation":"NEW_NATIVE_LEAF_OUTPUT",
            "source_artifact_assurance":"NEW_OUTPUT_OF_SCOPED_NATIVE_LEAN", "fresh_kernel_replay":False,
            "mathematical_acceptance":False}






def _late_completed_native_reader(root):
    return native_parent_catalog.late_reader(root)






@contextmanager
def _publication_evidence(root, row, expected=None):
    parent_setup = _static_native_parent_catalog
    l4 = _paid_l4_context.get()
    with parent_setup.publication_read(root, integrated_inputs=True, owner=l4.publication_view if l4 is not None else None,
                                      ordinary=l4.ordinary_inputs if l4 is not None else None) as view:
        if not view.borrow_attempted:
            view.borrow_attempted = True
            view.borrow = _BorrowedPaidInputs.select(view.root, row, expected)
        yield
    l4 = _paid_l4_context.get()
    if not view.proof_final:
        return
    if view.validations and l4 is not None:
        l4.record_registrations(view)
    if view.borrow is not None and view.borrow.files and l4 is not None:
        l4.record_borrow(view.borrow)
    owner = _batch_module.ACTIVE.get() if _batch_module is not None else None
    if owner is not None and row["build_id"] in owner.ids and owner.root == view.root:
        if not hasattr(owner, "parent_input_observations"):
            owner.parent_input_observations = []
        if len(owner.parent_input_observations) < 128:
            b = view.borrow
            owner.parent_input_observations.append({"original_build_id":row["build_id"],
                "inputs":view.parent_input_counts,"ordinary_record_reads":view.ordinary_counts, "borrowed_paths":len(b.files) if b else 0,
                "borrowed_hits":b.hits if b else 0,"borrowed_bytes":b.bytes if b else 0,
                "borrow_misses":b.misses if b else 0,"non_simple_finish_proof":b.origin_proof if b else None})



def _verify_original_publication_owner(root, conn, row, module, old, data):
    paid_l4.checked_owner()
    return paid_l4.verify_original_publication_owner(artifact_maps.R12, root, conn, row, module, old, data)


def recorded_native_publication(root, conn, row, module, expected):
    with _publication_evidence(root, row, expected):
        return _recorded_native_publication(root, conn, row, module, expected)


def _qualify_native_interval(root, row, interval):
    """Consume an original interval read here; recompute current domain checks.

    This internal computation grants no standalone authority. Its callers read
    the original publication/receipt themselves and bind this result back to it.
    """
    target = row["validated_target"]
    fp = leaf.strict_json(row["content_fingerprint"].encode())
    need(fingerprint_bound(fp, root) and fresh.canonical_hash(fp) == row["content_key"], "DIRECT_REQUEST_INPUT")
    actual = command(root, row["build_id"], fp["direct_inputs"]["toolchain"], target)
    need(interval["actual_command"] == actual, "RECORDED_DIRECT_NATIVE_COMMAND")
    try:
        resolver_current = leaf.toolchain(root) == fp["direct_inputs"]["toolchain"]
    except (OSError, ValueError, KeyError, TypeError):
        resolver_current = False
    obs = validate_recorded(root, interval["job"], interval["subject"]["module_before"],
        interval["metadata"]["module_artifacts"], interval["metadata"]["subject_sha256"],
        interval["wait_ref"], interval["actual"], require_output=True)
    terminal = legacy_evidence._current_observation(interval, resolver_current=resolver_current,
                                                   module_observation=obs)
    return terminal


def _recorded_native_publication(root, conn, row, module, expected):
    root = Path(root).resolve()
    target = row["validated_target"]
    if row["state"] == "FAILED" and row["build_id"] == "B-20261120T024035Z-e17bfb2b":
        reader = _received_original_reader(root)
        facts = reader.read(root, conn, row, module, expected)
        interval, recorded = facts["original_interval"], facts["recorded_terminal"]
        terminal = _qualify_native_interval(root, row, interval)
        obs = terminal["module_artifact_observation"]
        need(terminal["terminal"] is True and terminal["child_returncode"] == 0
             and terminal["resource_quiescence_qualified"] is True and obs["current"] is True
             and obs == recorded["module_artifact_observation"]
             and terminal["original_wait"] == recorded["original_wait"]
             and terminal["resource_observation"] == recorded["resource_observation"]
             and terminal["controller"] == recorded["controller"]
             and terminal["metadata_path"] == recorded["metadata_path"],
             "REFUSED_ORIGINAL_CURRENT_BINDING")
        need(reader.read(root, conn, row, module, expected) == facts,
             "RECEIPT_CHANGED_DURING_DOMAIN_READ")
        return {**{key: facts[key] for key in ("summary", "artifacts", "before")},
                "controller_inputs_current": terminal["inputs_current"]}
    facts = publication_evidence.read_publication(root, conn, row, module, expected)
    interval = facts["interval"]
    need(module == _module(target) and selected(row["build_kind"], target), "OFFICIAL_COMPLETED_PRODUCER")
    terminal = _qualify_native_interval(root, row, interval)
    obs = terminal["module_artifact_observation"]
    need(terminal["terminal"] is True and terminal["resource_quiescence_qualified"] is True
         and obs["current"] is True and obs == facts["recorded_observation"], "DIRECT_PRODUCER_TERMINAL")
    old, data, published, event = (facts[k] for k in ("before", "output", "publication", "event"))
    if published["schema"] == "SCOPED_NATIVE_LATE_MAIN_PUBLICATION_V1":
        owner = _late_completed_native_reader(root).verify_reader(root, conn, row, event, published, terminal)
        need(owner == old["grant"], "ORIGINAL_OWNER_AT_GRANT")
    elif interval["named_r126"] and _science_applies(row):
        _science_grant_owner(root, conn, row, direct_output=True, module=module,
                             through=row["finished_at"], original_grant=old["grant"])
    else:
        _verify_original_publication_owner(root, conn, row, module, old, data)
    # Domain/grant reads may be long. Rejoin the original publication after them,
    # without repeating the mathematical dependency traversal or trusting a paid flag.
    confirmed = publication_evidence.read_publication(root, conn, row, module, expected)
    need(confirmed == facts, "PUBLICATION_CHANGED_DURING_DOMAIN_READ")
    result = {"module": module, "build_id": row["build_id"], "kind": TAG, "source": old["source"],
        "source_snapshot": old["source_snapshot"], "output": obs["binding"], "before": obs["before"],
        "setup_snapshot": data["setup_snapshot"], "original_wait": terminal["original_wait"],
        "resource_observation": terminal["resource_observation"], "source_owner": old["grant"],
        "event": {"event_id": event["event_id"], "row_sha256": fresh.canonical_hash(event)},
        "origin_observation": obs["origin_observation"], "source_artifact_assurance": obs["source_artifact_assurance"],
        "fresh_kernel_replay": False, "mathematical_acceptance": False}
    return {"summary": result, "artifacts": [data["output"]], "before": old,
            "controller_inputs_current": terminal["inputs_current"]}


_paid_l4_context = artifact_maps.R12.l4




@contextmanager
def paid_l4_scope(root, transaction_id, resource_check, *, emit=None):
    existing=_paid_l4_context.get()
    if existing is not None:
        need(existing.root==Path(root).resolve() and existing.transaction==transaction_id and
             existing.resource_check==resource_check,"NESTED_DISTINCT_L4_PAID_SCOPE")
        yield existing
        return
    scope=_PaidL4Maps(root,transaction_id,resource_check,emit)
    token=_paid_l4_context.set(scope)
    try:
        PublicationRead = _static_native_publication_state.PublicationRead; ordinary_publication_owner = _static_native_parent_catalog.ordinary_publication_owner; parent_input_reader = _static_native_publication_state.parent_input_reader
        scope.publication_view = PublicationRead(scope.root)
        with parent_input_reader().held_parent_input_scope(scope.root, check_budget=resource_check) as witness:
            with ordinary_publication_owner(scope.publication_view,resource_check) as ordinary:
                scope.held_setups, scope.ordinary_inputs = witness, ordinary
                yield scope
    finally:
        scope.held_setups = scope.ordinary_inputs = scope.publication_view = None
        _paid_l4_context.reset(token)
        scope.close()


def _group_asset_map(owner,root,row,old,pinned):
    """Check a named, already published asset in the currently admitted standalone read phase."""
    resources = _static_performance_resource_scheduling_r122
    if (owner.stopped or row["build_id"] not in owner.ids or owner.root!=Path(root).resolve()):
        return None
    snap,inputs=old["setup_snapshot"],old["inputs"]
    signed=inputs.get("derived_setup")
    if (not isinstance(signed,dict) or signed.get("sha256")!=snap["sha256"] or
            signed.get("bytes")!=snap["bytes"] or snap["path"]!=".coord/build_exit/"+row["build_id"]+".module.setup.json"):
        return None
    def current(check):
        maps=owner.maps
        previous=maps.resource_check
        maps.resource_check=check
        try:
            check()
            need(maps.guard is not None and maps.fallback is None,"GROUP_HAS_NO_LIVE_MAP")
            maps.between_grants()
            key=(row["validated_target"],fresh.canonical_hash(inputs),fresh.canonical_hash(snap))
            known=maps.completed.get(key)
            if known is not None:
                maps.memo=(key,dict(known))
            value,counters=maps.compute(row["validated_target"],inputs,snap,pinned,
                                        "finish" if known is not None else "prepare")
            need(value==old["artifact_map"],"GROUP_PUBLISHED_ASSET_MAP_CHANGED")
            check()
            return value
        except resources.ResourceDeferred:
            raise
        except (OSError,ValueError,RuntimeError) as exc:
            maps.fallback=type(exc).__name__+":"+str(exc)[:160]
            maps.close()
            token=_paid_independent_budget.set(check)
            try:
                check()
                value=_current_map(root,row["validated_target"],inputs,snap,pinned)
                need(value==old["artifact_map"],"INDEPENDENT_GROUP_ASSET_CHANGED")
                check()
                return value
            finally:_paid_independent_budget.reset(token)
        finally:
            maps.resource_check=previous
    def run_owned(check):
        if owner.worker is not None:
            return owner.submit(current,check).result()
        return current(check)
    slot=getattr(resources._ACTIVE_LOCAL,"current",None)
    if slot is not None:
        need(slot[0][0]==owner.root and slot[0][1]=="PAID_SCAN","DISTINCT_RESOURCE_ON_PAID_CONSUMER")
        return run_owned(slot[1])
    with closing(sqlite3.connect((owner.root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        with resources.heavy_verification(owner.root,db,operation="PAID_SCAN",
                                          transaction_id=owner.descriptor["group"]+row["build_id"]) as check:
            return run_owned(check)


@contextmanager
def _published_group_resource(root, row):
    resources = _static_performance_resource_scheduling_r122
    owner = _batch_module.ACTIVE.get() if _batch_module is not None else None
    if (owner is None or _paid_l4_context.get() is not None or owner.stopped or owner.root != Path(root).resolve()
            or row["build_id"] not in owner.ids or not (owner.maps.completed or owner.maps.protected_input_finish)
            or getattr(resources._ACTIVE_LOCAL, "current", None) is not None):
        yield
        return
    with closing(sqlite3.connect((owner.root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        with resources.heavy_verification(owner.root, db, operation="PAID_SCAN",
                                          transaction_id=owner.descriptor["group"]+row["build_id"]) as check:
            check()
            yield
            check()


def consumer(root, conn, row, module, expected):
    with _published_group_resource(root, row), _publication_evidence(root, row, expected):
        return _consumer(root, conn, row, module, expected)


def _consumer(root, conn, row, module, expected):
    result=recorded_native_publication(root,conn,row,module,expected)
    old=result["before"]
    pinned_dir=Path(old["toolchain"]["tools"]["lean"]["path"]).parent.parent
    owner = _batch_module.ACTIVE.get() if _batch_module is not None else None
    l4=_paid_l4_context.get()
    current=(l4.consume(row["validated_target"],old,pinned_dir) if l4 is not None else
             _group_asset_map(owner,root,row,old,pinned_dir) if owner is not None else None)
    if current is None:
        current = (l4.legacy(row,old,pinned_dir) if l4 is not None else
                   _current_map(root,row["validated_target"],old["inputs"],old["setup_snapshot"],pinned_dir))
    need(current==old["artifact_map"],"CURRENT_IMPORT_BYTES")
    return result


# Original science grant ownership; no scheduling or native execution lives here.
_SCIENCE_GRANT_SCHEMA = "SCIENCE_NATIVE_GRANT_R131_V1"






















def _parent_m1_sibling_inputs(root, db, spec, b1, configs, tool, revisions):
    native_parent_catalog.need(type(spec.registration) is int and native_parent_catalog.resolve(root, spec.target, db) == spec,
         "M1_SIBLING_REGISTRATION")
    implementation = native_parent_catalog._legacy_m1_reader()
    siblings = []
    entry = None
    expected_table = None
    prepared = None
    for name, bid in native_parent_catalog._M1_SIBLINGS:
        sibling = read_paid_parent(root, db, native_parent_catalog.ParentSubject(name, bid, KIND))
        row = db.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
        before = native_parent_catalog.leaf.strict_json(native_parent_catalog.leaf.bound(root, sibling["before"], retain=True, limit=native_parent_catalog.leaf.MAX_JSON_BYTES))
        output = native_parent_catalog.leaf.strict_json(native_parent_catalog.leaf.bound(root, sibling["output"], retain=True, limit=native_parent_catalog.leaf.MAX_JSON_BYTES))
        requested = grant_owner(root, db, row, direct_output=True, prospective=True, module=name)
        owner = before["grant"]
        native_parent_catalog.need(requested["grant_event"] < owner["grant_event"] < sibling["event"]["event_id"] < b1["event"]
             and dict(requested, grant_event=owner["grant_event"]) == owner
             and sibling["historical_complete_map"] == output["artifact_map_before_and_after"],
             "M1_SIBLING_ORIGINAL_REQUEST_AND_MAP")
        original = native_parent_catalog.resolve(root, sibling["source"]["path"], db)
        native_parent_catalog.need(native_parent_catalog._qualified_legacy_m1(original) and original.module == name
             and native_parent_catalog._source_header(root, original) == sibling["source"], "M1_SIBLING_SOURCE")
        # Check the original signed M1 graph once, using a real paid old subject.
        original_b1_record = parent_original_b1(root, db, original)
        if entry is None:
            entry = _legacy_m1_parent_input(root, db, original, original_b1_record, configs, tool)
            raw = native_parent_catalog.derive(root, spec, entry)
            prepared = native_parent_catalog.setup_ref(raw)
            expected_table = native_parent_catalog.leaf.strict_json(raw)
        actual_setup = native_parent_catalog.parent_bound(root, sibling["setup"], retain=True, limit=native_parent_catalog.leaf.MAX_JSON_BYTES)
        table = native_parent_catalog.leaf.strict_json(actual_setup)
        native_parent_catalog.need(table == dict(expected_table, name=name)
             and list(table["importArts"]) == list(expected_table["importArts"]), "M1_SIBLING_COMPONENT_TABLE")
        old_setup = native_parent_catalog.setup_ref(actual_setup)
        implementation.bound_result(original, original_b1_record, entry, old_setup)
        original_inputs = {"schema": implementation.SCHEMA, "source_sha256": original.digest,
                           "b1": original_b1_record, "parent": entry, "derived_setup": old_setup,
                           "legacy_reader": dict(native_parent_catalog.LEGACY_M1_READER), "toolchain": tool, "configs": configs,
                           "package_revisions": revisions, "historical_external_bytes_qualified": False}
        native_parent_catalog.need(before["inputs"] == original_inputs, "M1_SIBLING_ORIGINAL_INPUTS")
        siblings.append(sibling)
    inputs = {"schema": native_parent_catalog._M1_SIBLING_SCHEMA, "source_sha256": spec.digest, "b1": b1,
              "parent": dict(entry, sibling_complete_map=siblings[0]["historical_complete_map"]),
              "siblings": siblings, "derived_setup": prepared, "legacy_reader": dict(native_parent_catalog.CURRENT_PARENT_READERS["legacy_reader"]),
              "toolchain": tool, "configs": configs, "package_revisions": revisions,
              "historical_external_bytes_qualified": False}
    native_parent_catalog._bound_m1_sibling_inputs(spec, inputs, implementation)
    return inputs


def _parent_revalidate_registered_import(root, spec):
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect((root / ".coord/state.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        parent_original_b1(root, db, spec)
        paid = read_paid_parent(root, db, spec)
    raw, _ = native_parent_catalog.leaf.file_bytes(root, root / "lake-manifest.json", retain=True, limit=1 << 20)
    revisions = {p["name"]: p["rev"] for p in native_parent_catalog.leaf.strict_json(raw)["packages"]}
    native_parent_catalog._mathlib_import_reader().verify(root, spec, paid, revisions)


def parent_original_b1(root, db, spec):
    row = db.execute("SELECT * FROM builds WHERE build_id=?", (spec.b1,)).fetchone()
    if row is not None:
        prior_native.require_build(row["build_id"])
    native_parent_catalog.need(row is not None and row["build_kind"] == "LEAN_FILE" and row["validated_target"] == spec.target
         and row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
         and row["tokens"] == 0 and row["class"] == row["resource_class"] == "B1"
         and row["source_fingerprint"] == spec.digest and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
         and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
         and not native_parent_catalog.requests._execution_guard_request_provenance(db,root,row), "OFFICIAL_B1")
    terminal = native_parent_catalog.legacy_evidence.observe_standard_terminal(root,row,0)
    native_parent_catalog.need(terminal.get("terminal") is True and terminal["child_returncode"] == 0
         and terminal["resource_quiescence_qualified"], "B1_WAIT_AND_JOB")
    events = db.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",(spec.b1,)).fetchall()
    native_parent_catalog.need(len(events)==1,"B1_UNIQUE_PASS")
    event=events[0]; result=native_parent_catalog.leaf.strict_json(event["payload"].encode())
    native_parent_catalog.need(event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"] and not event["agent"]
         and result["ordinary_lean_original_wait"] == terminal["original_wait"]
         and result["resource_observation"] == terminal["resource_observation"] and result["stale_input"] is False
         and result["resource_lock_released"] is True and result["strict_inputs_current"] is True
         and result["actual_process_exit_code"] == 0 and result["exit_code"] == 0, "B1_PASS_BINDING")
    history = None
    if native_parent_catalog.re.fullmatch(r"TASK-FRONTIER-[0-9]{8}-R122-P02-R128-LEAN-LEAF-[A-Z0-9]+(?:-[A-Z0-9]+)*", row["task_id"]):
        history = native_parent_catalog.ordinary_history_reader()
        mode = history.owner_mode(db, row)
    if history is not None and mode == "MODERN_RUN_SLOT":
        owner = history.grant_owner(root, db, row, through=row["finished_at"], module=spec.module)
    else:
        owner = grant_owner(root,db,row,direct_output=False,through=row["finished_at"],module=spec.module)
    return {"build_id":spec.b1,"event":event["event_id"],"original_wait":terminal["original_wait"],
            "source_owner":owner}


def read_paid_parent(root, db, spec):
    row=db.execute("SELECT * FROM builds WHERE build_id=?",(spec.parent_build,)).fetchone()
    native_parent_catalog.need(row is not None and not native_parent_catalog.requests._execution_guard_request_provenance(db,root,row),"PARENT_REQUEST")
    prior_native.require_build(row["build_id"])
    _, output=native_parent_catalog.leaf.file_bytes(root,native_parent_catalog.leaf.paths(root,spec.parent_build,spec.parent_module)[0]["output"])
    expected={"build_id":spec.parent_build,"output":output}
    if row["build_kind"]=="LAKE_MODULE":
        descriptor = native_parent_catalog._ordinary_parent_descriptor(root, row, spec.parent_module, expected)
        result=module_producer(root,spec.parent_module,descriptor)
        old_digest=None
    else:
        native_parent_catalog.need(row["build_kind"]==KIND and row["validated_target"]==spec.parent_module.replace(".","/")+".lean","PARENT_KIND")
        result=recorded_native_publication(root,db,row,spec.parent_module,expected)
        prior_native.require_recorded_inputs(result["before"]["inputs"])
        old_digest=result["before"]["artifact_map"]
    ref=result["summary"]["setup_snapshot"]
    native_parent_catalog.need(ref["path"]==native_parent_catalog.leaf.paths(root,spec.parent_build,spec.parent_module)[0]["setup"].relative_to(root).as_posix(),"PARENT_SETUP_ORIGIN")
    artifact=native_parent_catalog.parent_file_bytes(root,_output(root,spec.parent_module))[1]
    native_parent_catalog.need(artifact in result["artifacts"],"PARENT_OLEAN")
    raw = native_parent_catalog.parent_bound(root, ref, retain=True, limit=native_parent_catalog.leaf.MAX_JSON_BYTES)
    prior_native.require_inherited_setup(root, raw, result["before"].get("inputs", {}),
                                                      module_producer)
    return {"module":spec.parent_module,"build_id":spec.parent_build,"event":result["summary"]["event"],
            "original_wait":result["summary"]["original_wait"],"output":output,"setup":ref,"before":result["summary"]["before"],
            "source":result["summary"]["source"],"olean":artifact,"historical_complete_map":old_digest}


def parent_trusted_inputs(root,spec):
    if isinstance(spec, native_parent_catalog.LockedLibrarySubject) or spec.target in native_parent_catalog.ORIGINAL_MARKED_TARGETS:
        return native_parent_catalog._read_external_evidence(_parent_trusted_inputs, root, spec)
    if native_parent_catalog._qualified_regular(spec) or native_parent_catalog._r6_parent_subject(spec):
        import sqlite3
        try:
            return _parent_trusted_inputs(root, spec)
        except (AttributeError, KeyError, TypeError, IndexError, OSError, sqlite3.Error) as e:
            label = "R6_PARENT" if native_parent_catalog._r6_parent_subject(spec) else "REGULAR_PARENT"
            raise ValueError(label + "_MALFORMED_EVIDENCE:" + type(e).__name__) from e
    if native_parent_catalog._qualified_external(spec) or native_parent_catalog.degree_subject(spec) or native_parent_catalog.marked_subject(spec):
        return native_parent_catalog._read_external_evidence(_parent_trusted_inputs, root, spec)
    return _parent_trusted_inputs(root, spec)


def _parent_trusted_inputs(root,spec):
    src=native_parent_catalog._source_header(root,spec)
    configs={n:native_parent_catalog.leaf.file_bytes(root,root/n)[1] for n in ("lean-toolchain","lake-manifest.json","lakefile.toml")}
    tool=native_parent_catalog.leaf.toolchain(root)
    manifest=native_parent_catalog.leaf.strict_json(native_parent_catalog.leaf.bound(root,configs["lake-manifest.json"],retain=True,limit=1<<20))
    revisions={}
    for p in manifest["packages"]:
        name,rev=p["name"],p["rev"]
        native_parent_catalog.need(p["type"]=="git" and native_parent_catalog.re.fullmatch(r"[A-Za-z0-9_-]+",name) and native_parent_catalog.re.fullmatch(r"[0-9a-f]{40}",rev)
             and name not in revisions, "PACKAGE_LOCK")
        native_parent_catalog.need(fresh._read_regular(root/".lake/packages"/name/".git/HEAD",nonempty=True).decode("ascii").strip()==rev,
             "PACKAGE_HEAD:"+name)
        revisions[name]=rev
    with native_parent_catalog._parent_database(root) as db:
        b1=parent_original_b1(root,db,spec)
        if spec.target in native_parent_catalog.ORIGINAL_MARKED_TARGETS:
            runtime = {"toolchain": tool, "configs": configs, "package_revisions": revisions}
            return _original_marked_inputs(root, db, spec, b1, runtime, native_parent_catalog.CURRENT_PARENT_READERS["original_marked_reader"])
        if isinstance(spec, native_parent_catalog.LockedLibrarySubject):
            native_parent_catalog.need(native_parent_catalog.resolve(root, spec.target, db) == spec, "LOCKED_LIBRARY_REGISTRATION")
            runtime = {"toolchain": tool, "configs": configs, "package_revisions": revisions}
            reader = native_parent_catalog.fixed_reader()
            native_parent_catalog.checked_union()
            return reader.verify(root, db, spec, b1, runtime, native_parent_catalog.CURRENT_PARENT_READERS["library_reader"])
        if isinstance(spec,native_parent_catalog.MultipleSubject):
            parents=[read_paid_parent(root,db,p) for p in spec.parents]
            for entry in parents:
                parent_before=native_parent_catalog.leaf.strict_json(native_parent_catalog.leaf.bound(root,entry["before"],retain=True,limit=native_parent_catalog.leaf.MAX_JSON_BYTES))
                native_parent_catalog.need(parent_before["configs"]==configs and parent_before["toolchain"]==tool,"PARENT_TOOLCHAIN_OR_CONFIG_CHANGED")
            _, derived = native_parent_catalog.multiple_setup(root, spec, parents)
            four = isinstance(spec, native_parent_catalog.FourParentSubject)
            inputs = {"schema": native_parent_catalog.FOUR_SCHEMA if four else native_parent_catalog.UNION_SCHEMA, "source_sha256": src["sha256"],
                      "b1": b1, "parents": parents, "derived_setup": derived, "toolchain": tool,
                      "configs": configs, "package_revisions": revisions, "union_reader": dict(native_parent_catalog.CURRENT_PARENT_READERS["union_reader"])}
            if four:
                inputs["four_parent_reader"] = dict(native_parent_catalog.CURRENT_FOUR_READER)
            return inputs
        r6 = native_parent_catalog._r6_parent_subject(spec)
        if r6 or native_parent_catalog._qualified_regular(spec):
            native_parent_catalog.need(type(spec.registration) is int and native_parent_catalog.resolve(root, spec.target, db) == spec,
                 "R6_PARENT_REGISTRATION" if r6 else "REGULAR_PARENT_REGISTRATION")
            implementation = native_parent_catalog._r6_parent_reader() if r6 else native_parent_catalog._regular_parent_reader()
            reader_key, binding = ("r6_reader", native_parent_catalog.CURRENT_PARENT_READERS["r6_reader"]) if r6 else ("regular_reader", native_parent_catalog.CURRENT_PARENT_READERS["regular_reader"])
            entry = (implementation.parent_input(root, db, spec, b1, configs, tool) if r6
                     else _regular_parent_input(root, db, spec, b1, configs, tool))
            prepared = native_parent_catalog.setup_ref(native_parent_catalog.derive(root, spec, entry))
            runtime = {"toolchain": tool, "configs": configs, "package_revisions": revisions}
            implementation.bound_result(spec, b1, entry, prepared, runtime)
            return {**runtime, "schema": implementation.SCHEMA, "source_sha256": src["sha256"],
                    "b1": b1, "parent": entry, "derived_setup": prepared,
                    reader_key: dict(binding), "historical_external_bytes_qualified": False}
        if native_parent_catalog._qualified_legacy_m1(spec):
            native_parent_catalog.need(type(spec.registration) is int and native_parent_catalog.resolve(root, spec.target, db) == spec,
                 "LEGACY_M1_REGISTRATION")
            implementation = native_parent_catalog._legacy_m1_reader()
            entry = _legacy_m1_parent_input(root, db, spec, b1, configs, tool)
            prepared = native_parent_catalog.setup_ref(native_parent_catalog.derive(root, spec, entry))
            implementation.bound_result(spec, b1, entry, prepared)
            implementation.bound_runtime({"toolchain":tool, "configs":configs, "package_revisions":revisions})
            return {"schema": implementation.SCHEMA, "source_sha256": src["sha256"], "b1": b1,
                    "parent": entry, "derived_setup": prepared, "legacy_reader": dict(native_parent_catalog.CURRENT_PARENT_READERS["legacy_reader"]),
                    "toolchain": tool, "configs": configs, "package_revisions": revisions,
                    "historical_external_bytes_qualified": False}
        if native_parent_catalog._qualified_m1_sibling_subject(spec):
            return _parent_m1_sibling_inputs(root, db, spec, b1, configs, tool, revisions)
        parent=read_paid_parent(root,db,spec)
        if native_parent_catalog.marked_subject(spec):
            native_parent_catalog.need(native_parent_catalog.resolve(root, spec.target, db) == spec, "MARKED_FACTOR_REGISTRATION")
            runtime = {"toolchain": tool, "configs": configs, "package_revisions": revisions}
            native_parent_catalog.checked_union()
            inputs = _marked_factor_inputs(root, db, spec, b1, parent, runtime)
            inputs["marked_reader"] = dict(native_parent_catalog.CURRENT_PARENT_READERS["marked_reader"])
            return inputs
        if native_parent_catalog.degree_subject(spec):
            native_parent_catalog.need(native_parent_catalog.resolve(root, spec.target, db) == spec, "DEGREE_TWO_REGISTRATION")
            runtime = {"toolchain": tool, "configs": configs, "package_revisions": revisions}
            reader = native_parent_catalog.degree_reader()
            native_parent_catalog.checked_union()
            result = reader.verify(root, db, spec, b1, parent, runtime)
            result["degree_two_reader"] = dict(native_parent_catalog.CURRENT_PARENT_READERS["degree_two_reader"])
            return result
    parent_before=native_parent_catalog.leaf.strict_json(native_parent_catalog.leaf.bound(root,parent["before"],retain=True,limit=native_parent_catalog.leaf.MAX_JSON_BYTES))
    native_parent_catalog.need(parent_before["configs"]==configs and parent_before["toolchain"]==tool,"PARENT_TOOLCHAIN_OR_CONFIG_CHANGED")
    setup=native_parent_catalog.derive(root,spec,parent)
    external = {}
    if native_parent_catalog._qualified_external(spec):
        external["mathlib_import"] = native_parent_catalog._mathlib_import_reader().verify(root, spec, parent, revisions)
    return {**external,"schema":"DERIVED_NATIVE_LEAF_INPUTS_V1","source_sha256":src["sha256"],"b1":b1,
            "parent":parent,"derived_setup":native_parent_catalog.setup_ref(setup),"toolchain":tool,"configs":configs,
            "package_revisions":revisions,"historical_external_bytes_qualified":parent["historical_complete_map"] is not None}


def parent_source(root, spec):
    binding = native_parent_catalog._source_header(root, spec)
    if isinstance(spec, native_parent_catalog.LockedLibrarySubject):
        parent_trusted_inputs(root, spec)
        return binding
    if (spec.target in native_parent_catalog.ORIGINAL_MARKED_TARGETS or native_parent_catalog._qualified_regular(spec) or native_parent_catalog._r6_parent_subject(spec)
            or native_parent_catalog.degree_subject(spec) or native_parent_catalog.marked_subject(spec)):
        # Re-read the registered signed evidence at the actual grant as well as at submission.
        parent_trusted_inputs(root, spec)
    if native_parent_catalog._qualified_external(spec):
        # The original grant gate invokes this again even if the request was queued earlier.
        native_parent_catalog._read_external_evidence(_parent_revalidate_registered_import, root, spec)
    return binding


def module_producer(root, module, expected):
    """Dispatch from an actual immutable row; every branch pays its original reader."""
    if "producer_snapshot" in expected:
        return ordinary_module_evidence.module_producer(root, module, expected)
    root = Path(root).resolve()
    with closing(strict_io._open_db(root)) as conn:
        conn.execute("BEGIN", ())
        found = conn.execute("SELECT * FROM builds WHERE build_id=?", (expected["build_id"],)).fetchone()
        ordinary_module_evidence.need(found is not None, "MODULE_BUILD_MISSING")
        row = dict(found)
        prior_native.require_build(row["build_id"])
        if intent._direct_leaf_target(row["build_kind"], row["validated_target"]):
            result = consumer(root, conn, row, module, expected)
            prior_native.require_recorded_inputs(result["before"]["inputs"])
            return result
    return ordinary_module_evidence.module_producer(root, module, expected)


def _original_marked_inputs(root, db, spec, b1, runtime, reader_ref):
    original_marked = native_parent_catalog.original_marked_reader()
    cal,scope=original_marked.obj(root,original_marked.CALIBRATION),original_marked.obj(root,original_marked.SCOPE)
    original_marked.subject(spec,cal,scope)
    original_marked.require(native_parent_catalog.resolve(root,spec.target,db)==spec,"LIVE_REGISTRATION")
    original=native_parent_catalog.degree_reader().check_replay(root,db)
    original_marked.require(original["setup"]==scope["old_ordinary_parent"]["later_selection"],"PAID_ORIGINAL_WITNESS")
    name=spec.module
    inputs=dict(runtime,schema=original_marked.SCHEMAS[name],source_sha256=spec.digest,b1=b1,derived_setup=original_marked.prepared(name,cal),
                original_marked_reader=dict(reader_ref),admitted_evidence=original_marked.proof(name))
    if name == original_marked.POWER:
        graph=original_marked.obj(root,original_marked.GRAPH)
        replay=original_marked.obj(root,original_marked.WITNESS_REPLAY)
        original_marked.require(replay["graph"]==original_marked.GRAPH and replay["setup"]==graph["donor_setup"]==original["setup"] and
                replay["original_map"]==original["before_after_map"] and replay["matched_facet_count"]==980,
                "PAID_DELTA_REPLAY")
        original_marked.check_graph(root,graph,runtime)
        inputs["parent"]=read_paid_parent(root,db,spec)
    else:
        inputs["parents"]=[read_paid_parent(root,db,p) for p in spec.parents[:2]]+[original_marked.checked_legacy(root,db,cal,scope)]
    original_marked.bound(root,spec,inputs,reader_ref)
    native_parent_catalog.checked_union()
    original_marked.setup(root,spec,inputs)
    return inputs



def _regular_parent_input(root, db, spec, b1, configs, tool):
    implementation = native_parent_catalog._regular_parent_reader()
    implementation.require(spec.module == implementation.CHILD and spec.digest == implementation.SOURCE and spec.b1 == implementation.SOURCE_B1 and
            spec.parent_module == implementation.PARENT and spec.parent_build == implementation.PARENT_BUILD and
            spec.registration == 60394 and implementation.digest(b1) == implementation.B1_DIGEST, "SUBJECT")
    root = implementation.Path(root).resolve()
    _, source = implementation.pinned(root, implementation.PART + ".lean", implementation.SOURCESHA)
    _, olean = implementation.pinned(root, implementation.CURRENT + "lib/lean/" + implementation.PART + ".olean", implementation.OLEANSHA)
    _, history = implementation.pinned(root, implementation.ARCHIVE + "lib/lean/" + implementation.PART + ".olean", implementation.OLEANSHA)
    reg,_ = implementation.leaf.file_bytes(root, root/"docs/registry/base_certificates.jsonl", retain=True, limit=4<<20)
    implementation.signed_rows(reg)
    signed = [implementation.signed_parent(root, *c, source, olean, history) for c in implementation.CERTS]
    old = implementation.original_run(root, db)
    current, setup = implementation.pinned(root, implementation.CURRENT + "ir/" + implementation.PART + ".setup.json", implementation.SETUPSHA)
    archived, old_setup = implementation.pinned(root, implementation.ARCHIVE + "ir/" + implementation.PART + ".setup.json", implementation.SETUPSHA)
    tr, tr1 = implementation.pinned(root, implementation.CURRENT + "lib/lean/" + implementation.PART + ".trace", implementation.TRACE_CURRENT)
    ar, tr2 = implementation.pinned(root, implementation.ARCHIVE + "lib/lean/" + implementation.PART + ".trace", implementation.TRACE_ARCHIVE)
    x,y = implementation.leaf.strict_json(tr), implementation.leaf.strict_json(ar)
    implementation.require(current == archived and x["depHash"] == "e834da163fc81295" and
            {k:v for k,v in x.items() if k!="log"} == {k:v for k,v in y.items() if k!="log"}, "TRACE_CONTEXT")
    observed = read_paid_parent(root, db, native_parent_catalog.ParentSubject(implementation.WITNESS,implementation.WITNESS_BUILD,"LEAN_FRESH_ARTIFACT"))
    before = implementation.leaf.strict_json(implementation.leaf.bound(root, observed["before"], retain=True, limit=implementation.leaf.MAX_JSON_BYTES))
    implementation.require(observed["event"]["event_id"] == 60353 and observed["setup"]["sha256"] == implementation.MODERN_SETUP and
            before["configs"] == configs and before["toolchain"] == tool, "MODERN_RUNTIME")
    data = implementation.leaf.strict_json(implementation.leaf.bound(root, observed["setup"], retain=True, limit=implementation.leaf.MAX_JSON_BYTES))
    implementation.check_tables(root, implementation.leaf.strict_json(current), implementation.leaf.strict_json(archived), data)
    evidence = {"certificates": signed, "archive_olean": history, "archive_setup": old_setup,
                "current_trace": tr1, "archive_trace": tr2, "qualified_modern_witness": observed,
                "original_imports": 2270, "matching_rows_including_own_olean": 2271}
    return {"module": implementation.PARENT, "build_id": implementation.PARENT_BUILD, "source":source, "olean":olean, "setup":setup,
            "old_native":old, "signed_reuse":evidence, "historical_complete_map":None}



def _marked_factor_inputs(root, db, spec, b1, parent, runtime):
    marked = native_parent_catalog.marked_reader()
    marked.bound(spec,b1,parent,marked.SETUP,runtime)
    scope, archived = marked.original(root,marked.SCOPE), marked.original(root,marked.MEMBERSHIP)
    marked.need(scope["membership"] == marked.MEMBERSHIP and scope["subject"] == archived["subject"] and
         scope["base"] == archived["only_project_parent"] and scope["extra"] == archived["single_extra_library"] and
         scope["library_witness"] == archived["paid_narrow_membership"], "SOURCE_PROVENANCE")
    old = native_parent_catalog.degree_reader()
    replay = old.check_replay(root,db)
    n = scope["library_witness"]
    marked.narrow_publication(root, db, n, native_parent_catalog.DEGREE_READER)
    table = marked.original(root,n["setup"])["importArts"]
    marked.order_and_sources(root,runtime["package_revisions"],archived,replay,table)
    marked.setup(root,parent)
    return {**runtime, "schema":marked.SCHEMA, "source_sha256":marked.SOURCE, "b1":b1, "parent":parent, "derived_setup":dict(marked.SETUP),
            "marked_library":marked.proof(), "historical_external_bytes_qualified":True}



def _legacy_m1_parent_input(root, db, spec, b1, configs, tool):
    reader = native_parent_catalog._legacy_m1_reader()
    material = reader.parent_material(root, db, spec, b1)
    child = module_producer(material[0], reader.CHILD,
                            {"build_id": reader.CHILD_BUILD, "output": material[1]["output"]})["summary"]
    return reader.parent_input_from_material(material, child, configs, tool)


def module_production_origin(root, module, expected):
    """Authenticate original production and its current output, not its full recipe.

    The mathematical caller must separately check the complete required source/
    olean closure. Public module_producer/consumer retain their full-map gate.
    """
    if "producer_snapshot" in expected:
        return ordinary_module_evidence.module_producer(root, module, expected)
    root = Path(root).resolve()
    with closing(strict_io._open_db(root)) as conn:
        conn.execute("BEGIN", ())
        found = conn.execute("SELECT * FROM builds WHERE build_id=?", (expected["build_id"],)).fetchone()
        ordinary_module_evidence.need(found is not None, "MODULE_BUILD_MISSING")
        row = dict(found)
        prior_native.require_build(row["build_id"])
        import historical_owned_module_origin_r131 as historical_owned
        historical_version = historical_owned.select_version(root, conn, row)
        if historical_version is not None:
            return historical_owned.module_production_origin(
                root, conn, row, module, expected, version=historical_version)
        if intent._direct_leaf_target(row["build_kind"], row["validated_target"]):
            import historical_registration_archive_r131 as original_archives
            from contextlib import nullcontext
            archive_scope = (original_archives.origin_read(root, row)
                if original_archives.eligible_build(row) else nullcontext(None))
            with archive_scope as archive_view:
                with _published_group_resource(root, row), _publication_evidence(root, row, expected):
                    result = recorded_native_publication(root, conn, row, module, expected)
                prior_native.require_recorded_inputs(result["before"]["inputs"])
                if archive_view is not None and archive_view["archives"]:
                    result = dict(result)
                    result["summary"] = dict(result["summary"])
                    result["summary"]["historical_registered_card_archives"] = {
                        "schema": archive_view["schema"],
                        "archives": list(archive_view["archives"]),
                        "registrations": list(archive_view["registrations"]),
                        "current_registered_card_inputs": False,
                        "fresh_kernel_replay": False, "mathematical_acceptance": False}
            return result
    return ordinary_module_evidence.module_producer(root, module, expected)
