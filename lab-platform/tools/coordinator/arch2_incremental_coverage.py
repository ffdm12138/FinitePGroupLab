"""Versioned Main acceptance of a bounded paid current theorem branch.

This endpoint retains the complete registry denominator. It does not change
legacy coverage readers, certify extra loaded inventory, or advance stages.
"""

import build_terminal
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3

import arch2_acceptance as authority_api
import arch2_replay_settlement as io
import theorem_tree_lineage as lineage
from basis_inventory import canonical_hash
import build_resources
import build_neg_cache as cache
from basis_portfolio import asset_check
from asset_semantics_v2 import PROFILE, VALID
from core import emit, emit_err, require_main_actor

SCHEMA = "ARCH2_INCREMENTAL_ACCEPTANCE_REQUEST_V1"
AUTH = "ARCH2_INCREMENTAL_ACCEPTANCE_AUTHORIZED_V1"
RESULT = "ARCH2_INCREMENTAL_ACCEPTANCE_DECISION_V1"
MAIN = lineage.MAIN
MODULE = "tools/coordinator/arch2_incremental_coverage.py"
REGISTRY = "docs/registry/base_contracts.json"
IMPLEMENTATIONS = frozenset({
    MODULE, lineage.MODULE, "tools/coordinator/arch2_acceptance.py",
    "tools/coordinator/basis_portfolio.py", "tools/coordinator/generation_recovery.py",
    "tools/coordinator/build_neg_cache.py", "tools/coordinator/builds.py",
    "tools/coordinator/build_resources.py", "tools/coordinator/build_runner.py",
    "tools/coordinator/main_cli.py", "tools/coordinator/asset_semantics_v2.py",
    "tools/coordinator/theorem_tree.py", "tools/coordinator/ancestor_kernel.py",
    "tools/coordinator/bounded_inspector.lean", "tools/coordinator/bounded_ancestor_kernel.lean",
})
need = authority_api.need
ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error)


def request_value(root, reference):
    value = lineage.protected_json(root, reference)
    io.exact_keys(value, {"schema","issued_at","expires_at","execution_context","output",
        "registry","selected_assets","resource_acceptance","resource_acceptance_event",
        "cache_reclassification","implementation_refs"}, "INCREMENTAL_REQUEST_FIELDS")
    need(value["schema"] == SCHEMA and Path(__file__).resolve() == root / MODULE,
         "INCREMENTAL_REQUEST_SCHEMA_OR_ORIGIN")
    need(type(value["output"]) is str and value["output"].startswith(MAIN), "MAIN_OUTPUT_PATH")
    refs = value["implementation_refs"]
    need(type(refs) is list and len(refs) == len(IMPLEMENTATIONS)
         and {r["path"] for r in refs} == IMPLEMENTATIONS, "EXACT_INCREMENTAL_IMPLEMENTATIONS")
    for ref in refs:
        io.read_ref(root, ref)
    need(value["registry"]["path"] == REGISTRY, "CANONICAL_REGISTRY_REQUIRED")
    io.read_ref(root, value["registry"])
    selected = value["selected_assets"]
    need(type(selected) is list and bool(selected), "EMPTY_SELECTED_ASSETS")
    for item in selected:
        io.exact_keys(item, {"asset_id","profile","contract_sha256","scope_sha256"},
                      "EXACT_SELECTED_ASSET_FIELDS")
    names = [x["asset_id"] for x in selected]
    need(names == sorted(set(names)), "DUPLICATE_OR_UNSORTED_SELECTED_ASSETS")
    return value


def resource_gate(root, conn, value):
    accepted = lineage.protected_json(root, value["resource_acceptance"])
    need(accepted["schema"] == "R11_MAIN_RESOURCE_ENGINEERING_ACCEPTANCE_V1"
         and accepted["decision"] == "ACCEPT_SCOPED_INSTALLED_ORDINARY_LEAN_FILE_RESOURCE_AND_TERMINAL_BEHAVIOR"
         and accepted["actor"] == "main" and accepted["mathematical_L3"] is False
         and accepted["ARCH2_FINAL_ACCEPTED"] is False, "RESOURCE_ENGINEERING_SCOPE")
    row = conn.execute("SELECT * FROM events WHERE event_id=?",
                       (value["resource_acceptance_event"],)).fetchone()
    need(row is not None and row["agent"] == "main" and row["event_type"] == "PROGRESS"
         and row["task_id"] == accepted["task_id"] and row["run_id"] == accepted["run_id"]
         and io.exact_json(row["payload"]) == {
             "kind":"R11_RESOURCE_ENGINEERING_ACCEPTANCE", "receipt":value["resource_acceptance"],
             "decision":accepted["decision"], "mathematical_acceptance":False},
         "OFFICIAL_RESOURCE_ACCEPTANCE_EVENT")
    io.read_ref(root, accepted["current_policy"])
    for field in ("candidate_manifest","independent_review","installation","focused_tests","focused_raw_log"):
        io.read_ref(root, accepted[field])
    native = accepted["native_execution"]
    build = conn.execute("SELECT * FROM builds WHERE build_id=?", (native["build"]["build_id"],)).fetchone()
    need(build is not None and build["state"] == "FAILED" and build["exit_code"] == 1,
         "ORIGINAL_RESOURCE_NONZERO_BUILD")
    terminal = build_terminal.terminal_observation(root, build, 1)
    need(terminal["terminal"] is True and terminal["child_returncode"] == 1
         and terminal["resource_quiescence_qualified"] is True
         and terminal["original_wait"] == native["original_wait"]
         and terminal["resource_observation"]["binding"] == native["resource_receipt"],
         "ORIGINAL_RESOURCE_NATIVE_EVIDENCE")
    # All nonordinary kinds follow the same before-lock branch. The closed
    # structured kinds and an unknown future kind are sampled without native calls.
    deferred = {}
    for kind in ("LAKE_MODULE","LAKE_PROJECT_CHECK","BASIS_REPLAY","LEAN_FRESH_ARTIFACT",
                 "LAKE_FRESH_BASELINE","LAKE_GENERATION_RECOVERY","UNSUPPORTED_FUTURE_KIND"):
        result = build_resources.preflight(root, kind)
        need(result["allowed"] is False and result["qualified"] is False
             and result["reason"] == "RESOURCE_MONITOR_UNSUPPORTED_BUILD_KIND",
             "UNMONITORED_KIND_NOT_DEFERRED:" + kind)
        deferred[kind] = result["reason"]
    return {"historical_engineering_acceptance":value["resource_acceptance"],
        "official_event_id":value["resource_acceptance_event"],
        "actual_nonzero_wait":terminal["original_wait"],
        "monitored_execution_kind":"LEAN_FILE", "unsupported_kind_admission":"DEFER_BEFORE_RESOURCE_LOCK",
        "deferred_kinds":deferred,
        "fresh_kernel_zero_required_by_each_selected_asset":True,
        "all_build_kinds_monitored":False}


def cache_gate(root, conn, value):
    """Read the immutable audited CAS receipt; never rerun a mutation."""
    result = lineage.protected_json(root, value["cache_reclassification"])
    need(result["schema"] == cache.RECLASSIFY_RESULT
         and result["decision"] == "DERIVED_OOM_CLASS_RECLASSIFIED"
         and result["original_actual_exit_code"] == 1
         and result["before"]["fail_class"] == cache.FAIL_LEAN_PROOF
         and result["after"] == dict(result["before"], fail_class=cache.FAIL_ENV_RESOURCE),
         "HISTORICAL_OOM_RECLASSIFICATION")
    original = conn.execute("SELECT * FROM builds WHERE build_id=?", (result["build_id"],)).fetchone()
    need(original is not None and io.digest(dict(original)) == result["build_row_sha256"]
         and original["state"] == "FAILED" and original["exit_code"] == 1,
         "ORIGINAL_FAILED_BUILD_CHANGED")
    row = conn.execute("SELECT * FROM build_neg_cache WHERE content_key=?",
                       (result["after"]["content_key"],)).fetchone()
    need(row is not None and dict(row) == result["after"], "ACTIVE_OOM_DERIVED_CACHE_NOT_REPAIRED")
    for field in ("original_wait","stderr"):
        io.read_ref(root,result[field])
    wanted = {"kind":cache.RECLASSIFY_RESULT, "request":result["request"],
        "receipt":value["cache_reclassification"], "before_sha256":io.digest(result["before"]),
        "after_sha256":io.digest(result["after"]), "original_build_row_sha256":result["build_row_sha256"],
        "authorization_event":result["authorization_event"]}
    events = conn.execute("SELECT * FROM events WHERE event_type='PROGRESS' AND agent='main' AND build_id=?",
                          (result["build_id"],)).fetchall()
    matches = [dict(e) for e in events if io.exact_json(e["payload"]) == wanted]
    need(len(matches) == 1, "OFFICIAL_CACHE_RECLASSIFICATION_EVENT")
    return {"receipt":value["cache_reclassification"],"event_id":matches[0]["event_id"],
            "original_build_failed_actual_exit":1,"mathematical_failure_suppression_removed":True}


def canonical_scope(root, registry_ref, selected):
    registry = io.exact_json(io.read_ref(root,registry_ref))
    contracts = registry["assets"]
    by_id = {c["asset_id"]:c for c in contracts}
    need(len(by_id) == len(contracts), "DUPLICATE_CANONICAL_ASSET")
    chosen = {x["asset_id"]:x for x in selected}
    need(set(chosen) <= set(by_id), "UNREGISTERED_SELECTED_ASSET")
    rows, qualified, unpaid, debts = [], [], [], []
    partition = {"QUALIFIED":[],"EXCLUDED_WITH_REASON":[],"FORMAL_UNPAID":[]}
    for index, contract in enumerate(contracts):
        key = contract["asset_id"]
        item = {"asset_id":key,"contract_sha256":canonical_hash(contract),
            "contract_pointer":"/assets/"+str(index),"modules":contract["modules"],
            "declarations":contract["declarations"],"proof_roots":[]}
        if key not in chosen:
            status = "EXCLUDED_WITH_REASON" if contract.get("assurance_profile") == PROFILE else "FORMAL_UNPAID"
            item.update(classification=status,reason_codes=[
                "OUTSIDE_REQUESTED_CURRENT_BOUNDED_BRANCH" if status == "EXCLUDED_WITH_REASON"
                else "CURRENT_INCREMENTAL_PROFILE_AND_ACCEPTANCE_UNPAID"])
            partition[status].append(key);unpaid.append(item);rows.append(item);continue
        try:
            request = chosen[key]
            need(request["profile"] == PROFILE and request["contract_sha256"] == canonical_hash(contract)
                 and request["scope_sha256"] == canonical_hash(contract["accepted_scope"]), "SELECTED_CURRENT_CONTRACT")
            need(set(contract["dependency_asset_ids"]) <= set(chosen), "SELECTED_ASSET_DEPENDENCIES_OMITTED")
            verdict = asset_check(root,key,profile=PROFILE,
                contract_sha256=request["contract_sha256"],scope_sha256=request["scope_sha256"])
            evidence = verdict["current_asset_evidence"]
            need(verdict["asset_reuse_ready"] is True and verdict["blockers"] == []
                 and evidence["status"] == VALID
                 and evidence["acceptance_schema"] == lineage.CERTIFICATE_SCHEMA
                 and evidence["complete_required_ancestor_acceptance"] is True,
                 "CURRENT_INCREMENTAL_ASSET_UNPAID:"+str(evidence.get("reasons")))
            closure = evidence["required_ancestor_closure"]
            roots = sorted(contract["asset_declarations"])
            need(bool(roots) and set(roots) <= set(closure["requested_roots"])
                 and closure["fresh_kernel_replay"] is True
                 and closure["whole_environment_qualified"] is False, "EXACT_PAID_PROOF_ROOTS")
            uses = evidence["actual_consumer_dependencies"]
            need(bool(uses) and {u["parent"] for u in uses} >= set(roots)
                 and all(u["actual_body_dependency_path"][0] == u["consumer"]
                         and u["actual_body_dependency_path"][-1] == u["parent"]
                         and len(u["actual_body_dependency_path"]) >= 2 for u in uses),
                 "REAL_PAID_BODY_CONSUMER_REQUIRED")
            item.update(classification="QUALIFIED",reason_codes=[],proof_roots=roots,
                accepted_scope=contract["accepted_scope"],consumer_edges=uses,current_asset_evidence=evidence)
            qualified.append(item);partition["QUALIFIED"].append(key)
        except ERRORS as exc:
            item.update(classification="FORMAL_UNPAID",reason_codes=["CURRENT_INCREMENTAL_ASSET_UNPAID"],
                        detail=str(exc))
            unpaid.append(item);partition["FORMAL_UNPAID"].append(key)
            debts.append({"code":"SELECTED_ASSET_UNPAID","asset_id":key,"detail":str(exc)})
        rows.append(item)
    need(sum(len(v) for v in partition.values()) == len(by_id)
         and {n for v in partition.values() for n in v} == set(by_id), "REGISTRY_PARTITION")
    if not qualified:
        debts.append({"code":"QUALIFIED_CANONICAL_SUBSET_EMPTY"})
    return {"registry":registry_ref,"asset_count":len(by_id),"asset_ids":sorted(by_id),
            "partition":partition,"assets":rows,"qualified_assets":qualified,"unpaid_assets":unpaid},debts


def evaluate(root,conn,value):
    debts,components=[],{}
    for label,callback in (("resources",resource_gate),("historical_oom_cache",cache_gate)):
        try:
            components[label]=callback(root,conn,value)
        except ERRORS as exc:
            debts.append({"code":label.upper()+"_UNPAID","detail":str(exc)})
    try:
        components["canonical_scope"],scope_debts=canonical_scope(root,value["registry"],value["selected_assets"])
        debts.extend(scope_debts)
    except ERRORS as exc:
        debts.append({"code":"CANONICAL_SCOPE_UNPAID","detail":str(exc)})
    return {"schema":RESULT,"decision":"ARCH2_FINAL_ACCEPTED" if not debts else "ARCH2_REFUSED",
        "scope_kind":"CURRENT_BOUNDED_QUALIFIED_REGISTERED_ASSET_SUBSET",
        "components":components,"unpaid":debts,"ARCH7_FINAL_ACCEPTED":False,"P02_FULLY_CERTIFIED":False,
        "stage_transition":"NONE","whole_environment_qualified":False,
        "assurance_boundary":"Current exact source/artifact lineage, finite empty-kernel ancestor replay, distinct current S-L review and Main L4; extra loaded inventory and all other registered asset debt remain explicit."}


def issue(root,request_ref,authorization_id):
    root=Path(root).resolve();value=request_value(root,request_ref)
    with closing(io._open_db(root)) as conn:
        auth=authority_api.authority(root,conn,value,request_ref,authorization_id,
            datetime.now(timezone.utc),authorization_kind=AUTH)
        decision=evaluate(root,conn,value)
    with closing(io._open_db(root,writable=True)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            need(request_value(root,request_ref)==value,"REQUEST_CHANGED")
            need(authority_api.authority(root,conn,value,request_ref,authorization_id,
                datetime.now(timezone.utc),authorization_kind=AUTH)==auth,"AUTHORITY_CHANGED")
            need(evaluate(root,conn,value)==decision,"EVIDENCE_CHANGED_BEFORE_ISSUE")
            decision.update(request=request_ref,authorization=auth,execution_context=value["execution_context"],
                issued_at_utc=datetime.now(timezone.utc).isoformat(),implementation_refs=value["implementation_refs"])
            receipt=io._write_new(root,value["output"],decision)
            identity=value["execution_context"]
            payload={"kind":RESULT,"decision":decision["decision"],"receipt":receipt,"request":request_ref,
                     "authorization":auth,"scope_kind":decision["scope_kind"],"stage_transition":"NONE"}
            cursor=conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,agent,payload) VALUES(?,?,?,?,?,?)",
                (decision["issued_at_utc"],"PROGRESS",identity["task_id"],identity["run_id"],"main",
                 json.dumps(payload,ensure_ascii=False,sort_keys=True)))
            conn.commit()
        except Exception:
            conn.rollback();raise
    return {**decision,"receipt":receipt,"event_id":cursor.lastrowid}


def cmd_arch2_incremental(args):
    if not require_main_actor(args,"ARCH2_INCREMENTAL_ACCEPTANCE"):
        return 1
    try:
        root=Path(args.root).resolve()
        need(Path(args.db).resolve()==root/".coord/state.sqlite","CANONICAL_DB_REQUIRED")
        result=issue(root,io.reference(root,args.request),args.authorization_event)
        emit(json.dumps(result,ensure_ascii=False,sort_keys=True))
        return 0 if result["decision"]=="ARCH2_FINAL_ACCEPTED" else 1
    except ERRORS as exc:
        emit_err("ARCH2_INCREMENTAL_ACCEPTANCE_REFUSED="+str(exc))
        return 1
