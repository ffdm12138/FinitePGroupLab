"""Direct native, single non-module leaf production from an observed failed Lake setup."""
from __future__ import annotations

from contextlib import closing, contextmanager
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

import native_parent_catalog
import native_artifact_map as artifact_maps
import scoped_native_runtime as runtime_sources
import scoped_paid_l4_context as paid_l4
from scoped_paid_l4_context import LiveL4Maps as _PaidL4Maps, LiveBorrowedInputs as _BorrowedPaidInputs
from scoped_leaf_producer_r12 import _recorded_native_publication
from native_grant_evidence import check_lock
import scoped_native_execution as execution


import build_resources as _static_build_resources
import native_parent_catalog as _static_native_parent_catalog
import native_publication_state as _static_native_publication_state
import performance_resource_scheduling_r122 as _static_performance_resource_scheduling_r122

def _execution_owner():
    """Bind the actual R126 execution owner before entering its moved code."""
    path = Path(__file__).resolve().with_name("scoped_native_execution.py")
    raw, _ = leaf.file_bytes(path.parent, path, retain=True, limit=512 << 10)
    runtime_sources.require_current_reader(execution, path, raw)
    need(execution.artifact_maps is artifact_maps and
         _live_phase_guards is execution._r126_live_phase_guards and
         _paid_map_context is execution._r126_paid_map_context and
         _paid_independent_budget is execution._r126_paid_independent_budget and
         _paid_l4_context is execution._r126_paid_l4_context, "EXECUTION_CONTEXT_SPLIT")
    return execution


_HISTORICAL_WINDOWS_READER = ("b5e4a7ffe49271cd0ceadc7a5dcfc899aab70f2c8f663389b33f581156652033", 39353)
KIND = "LEAN_FRESH_ARTIFACT"
TAG = "SCOPED_NATIVE_LEAF_V1"
MODULE = "FinitePGroups.FrontierR4.PGroupSelfUpperRestrictionWitness"
TARGET = MODULE.replace(".", "/") + ".lean"
PARENTS = ("FinitePGroups.FrontierR4.PCentralPowerLowerAssembly",
           "FinitePGroups.FrontierR4.PGroupNativeInflationRestriction")
SOURCE = "6f53f5125ddf7ea20d17c14078a77bbaf17634d3953cdb3328ad1ee063ef9006"
SETUP = "08a24ed92136324a3f507854ee3072b8d7b5ff5b81fe78705bc7d76d6a59cd0f"
BEFORE = "e336806c71846b25dbdcfd49f48b82bb199485c4923d0d6d604ff482db8b93c7"
AFTER = "9272773a07a7a244c84c4aa8fc64ec392790aadf39f33a4f8eea50c3aa50dd93"
B1 = "B-20261119T071743Z-4a748a69"
B2 = "B-20261119T072717Z-bb786382"
RESERVE_RC = 3758096385
EVIDENCE = "work/session/R12-20261119/upper-restriction-witness"
OPTIONS = {"weak.linter.mathlibStandardSet": True, "relaxedAutoImplicit": False,
           "pp.unicode.fun": True, "maxSynthPendingDepth": 3}


def need(ok, reason):
    if not ok:
        raise ValueError("DIRECT_LEAF:" + reason)


def _derived(target, root=None, conn=None):
    return _execution_owner().r126__derived(target, root, conn)


def _module(target):
    return _execution_owner().r126__module(target)


def source_digest(target, root=None):
    return _execution_owner().r126_source_digest(target, root)


def selected(kind, target):
    return _execution_owner().r126_selected(kind, target)


def target_check(root, target):
    return _execution_owner().r126_target_check(root, target)


def _output(root, module):
    return _execution_owner().r126__output(root, module)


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
    return _execution_owner().r126_trusted_inputs(root, target)


_live_phase_guards = execution._r126_live_phase_guards


_paid_map_context = execution._r126_paid_map_context
_paid_independent_budget = execution._r126_paid_independent_budget



def _paid_batch_provider():
    return _execution_owner().r126__paid_batch_provider()


def _paid_change_reader():
    return _execution_owner().r126__paid_change_reader()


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


def _stage(root, bid, target=TARGET):
    return _execution_owner().r126__stage(root, bid, target)


def command(root, bid, tools, target=TARGET):
    return _execution_owner().r126_command(root, bid, tools, target)











def grant_owner(root, conn, row, *, direct_output, through=None, prospective=False, module=MODULE):
    return _execution_owner().r126_grant_owner(root, conn, row, direct_output=direct_output, through=through, prospective=prospective, module=module)


def _grant_owner(root, conn, row, *, direct_output, module, through=None, prospective=False, original_grant):
    return _execution_owner().r126__grant_owner(root, conn, row, direct_output=direct_output, module=module, through=through, prospective=prospective, original_grant=original_grant)


def verify_single_head(record, pid):
    return _execution_owner().r126_verify_single_head(record, pid)


def _current_map(root, target, inputs, snapshot, pinned, *, initial=False, phase='consumer'):
    return _execution_owner().r126__current_map(root, target, inputs, snapshot, pinned, initial=initial, phase=phase)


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



def publish(root, row, terminal, lock_receipt):
    return _execution_owner().r126_publish(root, row, terminal, lock_receipt)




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
    owner = _execution_owner().r126_batch_module().ACTIVE.get() if _execution_owner().r126_batch_module() is not None else None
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
    return paid_l4.verify_original_publication_owner(artifact_maps.R126, root, conn, row, module, old, data)


def recorded_native_publication(root, conn, row, module, expected):
    with _publication_evidence(root, row, expected):
        return _recorded_native_publication(root, conn, row, module, expected)




_paid_l4_context = execution._r126_paid_l4_context




@contextmanager
def paid_l4_scope(root, transaction_id, resource_check, *, emit=None):
    _execution_owner()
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
    owner = _execution_owner().r126_batch_module().ACTIVE.get() if _execution_owner().r126_batch_module() is not None else None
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
    owner = _execution_owner().r126_batch_module().ACTIVE.get() if _execution_owner().r126_batch_module() is not None else None
    l4=_paid_l4_context.get()
    current=(l4.consume(row["validated_target"],old,pinned_dir) if l4 is not None else
             _group_asset_map(owner,root,row,old,pinned_dir) if owner is not None else None)
    if current is None:
        current = (l4.legacy(row,old,pinned_dir) if l4 is not None else
                   _current_map(root,row["validated_target"],old["inputs"],old["setup_snapshot"],pinned_dir))
    need(current==old["artifact_map"],"CURRENT_IMPORT_BYTES")
    return result
