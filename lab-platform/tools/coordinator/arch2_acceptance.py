"""Main ARCH2 decision over existing current-evidence validators.

This issuer accepts only an explicitly enumerated, nonempty current qualified
asset subset. It preserves every other registered asset as unpaid/excluded.
The collector's diagnostic limits remain unchanged; this is neither a global
runtime certificate nor ARCH7/P02 authority. No import-time IO or Lean launch.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3

import arch2_replay_settlement as io
import arch2_coverage as coverage
from basis_portfolio import asset_check
from asset_semantics_v2 import PROFILE, VALID, read_rows_strict
from arch2_direct_coverage import validate_direct_coverage
from core import emit, emit_err, require_main_actor

SCHEMA = "ARCH2_ACCEPTANCE_REQUEST_V1"
AUTH = "ARCH2_ACCEPTANCE_AUTHORIZED_V1"
RESULT = "ARCH2_ACCEPTANCE_DECISION_V1"
MAIN = "work/session/R10-20261117/main/"
REGISTRY = "docs/registry/base_contracts.json"
MODULE = "tools/coordinator/arch2_acceptance.py"
IMPLEMENTATIONS = frozenset({
    MODULE, "tools/coordinator/main_cli.py", "tools/coordinator/arch2_direct_coverage.py",
    "tools/coordinator/arch2_coverage.py", "tools/coordinator/arch2_collector.py",
    "tools/coordinator/basis_generation.py", "tools/coordinator/basis_portfolio.py",
    "tools/coordinator/asset_semantics_v2.py", "tools/coordinator/arch2_replay_settlement.py",
    "tools/coordinator/build_runner.py",
})
CASES = frozenset({"exit0", "exit7", "wait_once", "metadata_once", "stdout_flush",
                   "replay", "locks", "wait_forever"})
ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error)


class AcceptanceError(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise AcceptanceError(reason)


def bound(root, ref, *, main=False):
    need(not main or ref["path"].startswith(MAIN), "PROTECTED_MAIN_INPUT_REQUIRED")
    return io.exact_json(io.read_ref(root, ref))


def implementations(root, refs):
    need(type(refs) is list and len(refs) == len(IMPLEMENTATIONS),
         "CURRENT_IMPLEMENTATION_SET")
    seen = set()
    for ref in refs:
        need(ref["path"] in IMPLEMENTATIONS and ref["path"] not in seen,
             "CURRENT_IMPLEMENTATION_PATH")
        io.read_ref(root, ref)
        seen.add(ref["path"])
    need(seen == IMPLEMENTATIONS and Path(__file__).resolve() == (root / MODULE).resolve(),
         "CURRENT_ISSUER_ORIGIN")


def request_value(root, request_ref):
    value = bound(root, request_ref, main=True)
    io.exact_keys(value, {"schema", "issued_at", "expires_at", "execution_context",
        "output", "implementation_refs", "policy", "evidence", "scope",
        "broker_manifest", "broker_acceptance", "broker_acceptance_event"}, "ARCH2_REQUEST_FIELDS")
    need(value["schema"] == SCHEMA, "REQUEST_SCHEMA")
    identity = value["execution_context"]
    io.exact_keys(identity, {"task_id", "run_id", "worker_id", "lease_id",
                            "fencing_generation", "attempt_id"}, "ARCH2_EXECUTION_CONTEXT")
    need(all(type(identity[k]) is str and identity[k] for k in identity
             if k != "fencing_generation") and type(identity["fencing_generation"]) is int
             and identity["fencing_generation"] >= 0, "EXECUTION_CONTEXT_VALUE")
    io.relative_path(value["output"])
    implementations(root, value["implementation_refs"])
    return value


def authority(root, conn, value, request_ref, authorization_id, now, *, authorization_kind=AUTH):
    """An exact official Main event and a live task/fence are both required."""
    need(type(authorization_id) is int and authorization_id > 0, "AUTHORIZATION_EVENT_ID")
    row = conn.execute("SELECT * FROM events WHERE event_id=?", (authorization_id,)).fetchone()
    need(row is not None, "MAIN_AUTHORIZATION_EVENT_ABSENT")
    event, identity = dict(row), value["execution_context"]
    expected = {"kind": authorization_kind, "request": request_ref, "execution_context": identity}
    need(event["event_type"] == "PROGRESS" and event["agent"] == "main"
         and event["task_id"] == identity["task_id"] and event["run_id"] == identity["run_id"]
         and event["build_id"] == "" and io.exact_json(event["payload"]) == expected,
         "MAIN_AUTHORIZATION_EVENT")
    issued, expires = io.instant(value["issued_at"]), io.instant(value["expires_at"])
    need(issued <= io.instant(event["ts"]) <= now < expires, "AUTHORIZATION_EXPIRED")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (identity["task_id"],)).fetchone()
    lease = conn.execute("SELECT * FROM worker_leases WHERE lease_id=?",
                         (identity["lease_id"],)).fetchone()
    fence = conn.execute("SELECT * FROM task_fencing WHERE task_id=?",
                         (identity["task_id"],)).fetchone()
    need(task is not None and lease is not None, "LIVE_IDENTITY_ABSENT")
    # Canonical first claim: issue_worker_lease assigns an attempt without
    # materializing task_fencing. Never call current_fence here: it writes schema.
    generation, attempt = (fence["fencing_generation"], fence["current_attempt_id"]) if fence else (0, "")
    if generation == 0 and not attempt:
        attempt = lease["attempt_id"]
    need(task["state"] == "RUNNING" and task["owner_run_id"] == identity["run_id"]
         and lease["state"] == "ACTIVE" and all(lease[k] == identity[k] for k in identity)
         and type(generation) is int and generation == identity["fencing_generation"]
         and bool(attempt) and attempt == identity["attempt_id"], "LIVE_IDENTITY_OR_FENCE")
    heartbeat = io.instant(lease["last_heartbeat"])
    need(io.instant(lease["issued_at"]) <= heartbeat <= now < io.instant(lease["expires_at"])
         and 0 <= (now - heartbeat).total_seconds() <= 600
         and 0 <= (now - io.instant(task["heartbeat"])).total_seconds() <= 600,
         "LIVE_IDENTITY_STALE")
    candidates = conn.execute("SELECT lease_id,expires_at,fencing_generation FROM worker_leases "
        "WHERE task_id=? AND run_id=? AND state='ACTIVE'",
        (identity["task_id"], identity["run_id"])).fetchall()
    live = [row for row in candidates if row["fencing_generation"] == generation
            and io.instant(row["expires_at"]) > now]
    need(len(live) == 1 and live[0]["lease_id"] == identity["lease_id"],
         "UNIQUE_CURRENT_WORKER_LEASE_REQUIRED")
    paths = io.exact_json(task["write_set"])
    need(type(paths) is list and any(
        value["output"] == p or (p.endswith("/") and value["output"].startswith(p))
        for p in paths if type(p) is str), "OUTPUT_OUTSIDE_TASK_WRITE_SET")
    need(value["output"].startswith("work/session/")
         and "/private/" not in value["output"], "OUTPUT_PUBLIC_TASK_PATH")
    io._plain(root, value["output"], existing=False)
    io._control_gates(root, conn)
    need(not (root / "tools/coordinator/.lean_resource.lock").exists(),
         "LEAN_RESOURCE_LOCK_PRESENT")
    return {"event_id": authorization_id, "row_sha256": io.digest(event)}


def regressions(root, conn, value):
    """Consume the accepted original p01 evidence, including expected UNKNOWN."""
    receipt_ref = value["broker_acceptance"]
    receipt = bound(root, receipt_ref, main=True)
    event, payload = io._main_event(conn, value["broker_acceptance_event"])
    need(event["agent"] == "main" and event["event_type"] == "PROGRESS"
         and event["task_id"] == receipt["task_id"] and event["run_id"] == receipt["run_id"]
         and payload.get("kind") == "R10_BROKER_ENGINEERING_ACCEPTANCE"
         and payload.get("receipt") == receipt_ref["path"]
         and payload.get("sha256") == receipt_ref["sha256"], "REGRESSION_MAIN_ACCEPTANCE")
    need(receipt["schema"] == "R10_MAIN_BROKER_ENGINEERING_ACCEPTANCE_V1"
         and receipt["decision"] == "ACCEPT_INSTALLED_SOURCE_AND_FOCUSED_FINITE_REGRESSIONS",
         "REGRESSION_ACCEPTANCE_SCOPE")
    production = io.reference(root, "tools/coordinator/build_runner.py")["sha256"]
    need(production == receipt["production_sha256"], "REGRESSION_CURRENT_BROKER_SHA")
    manifest = bound(root, value["broker_manifest"], main=True)
    need(manifest["schema"] == "R10_MAIN_ACCEPTED_BROKER_RAW_INPUTS_V1"
         and manifest["accepted_by"] == receipt_ref, "REGRESSION_MANIFEST")
    copied = {}
    for item in manifest["files"]:
        source, snapshot = item["source"], item["snapshot"]
        need(snapshot["path"].startswith(MAIN) and snapshot["path"] not in copied
             and {k: source[k] for k in ("bytes", "sha256")} ==
                 {k: snapshot[k] for k in ("bytes", "sha256")}, "REGRESSION_COPY_BINDING")
        need(io.reference(root, snapshot["path"]) == snapshot, "REGRESSION_RAW_CHANGED")
        copied[snapshot["path"]] = snapshot
    def one(suffix):
        selected = [ref for path, ref in copied.items() if path.endswith("/" + suffix)]
        need(len(selected) == 1, "REGRESSION_RAW_ABSENT:" + suffix)
        return selected[0], bound(root, selected[0])
    parent_ref, parent = one("p01.parent.json")
    suite_ref, suite = one("fx/p01/suite_result.json")
    need(parent_ref["sha256"] == receipt["p01_parent_sha256"]
         and suite_ref["sha256"] == receipt["p01_suite_sha256"], "REGRESSION_ACCEPTED_RAW")
    need(parent["state"] == "FINISHED" and type(parent["actual_test_wait_return"]) is int
         and parent["actual_test_wait_return"] == 0 and parent["timed_out"] is False
         and parent["production_sha256"] == parent["production_sha_after"] == production,
         "REGRESSION_PARENT_WAIT")
    need(suite["schema"] == "R10_BROKER_FINITE_REGRESSION_V1"
         and suite["candidate_sha256"] == suite["candidate_sha_after"] == production
         and suite["test_sha256"] == parent["test_sha256"] == parent["test_sha_after"]
         and suite["suite_pid"] == parent["test_pid"], "REGRESSION_SUITE_IDENTITY")
    test_ref, _ = next(((r, None) for p, r in copied.items()
                        if p.endswith("/test_broker_installed.py")), (None, None))
    need(test_ref is not None and test_ref["sha256"] == parent["test_sha256"],
         "REGRESSION_EXECUTED_TEST_SOURCE")
    cases = {c["case"]: c for c in suite["cases"]}
    need(set(cases) == CASES and len(suite["cases"]) == len(CASES), "REGRESSION_CASE_SET")
    for name, case in cases.items():
        need(case.get("ok") is True and type(case["actual_supervisor_wait_return"]) is int,
             "REGRESSION_CASE_RESULT:" + name)
        if name == "wait_forever":
            need(case["timed_out"] is True and case["actual_supervisor_wait_return"] != 0
                 and case["classification"] == "EXPECTED_CONTROLLED_TIMEOUT_CANDIDATE_EXIT_UNKNOWN",
                 "REGRESSION_UNKNOWN_CLASSIFICATION")
            _, meta = one("fx/p01/wait_forever/.coord/build_exit/B-fixture.metadata.json")
            need(meta["child_returncode"] is None and meta["returncode"] is None
                 and meta["wait_ref"] is None and meta["evidence_status"] == "PENDING",
                 "REGRESSION_UNKNOWN_PROMOTED")
            need(not any("/wait_forever/" in p and
                         p.endswith((".ordinary.wait.json", "/B-fixture.rc")) for p in copied),
                 "REGRESSION_UNKNOWN_EXIT_PUBLISHED")
            continue
        need(case["timed_out"] is False and case["actual_supervisor_wait_return"] == 0,
             "REGRESSION_CASE_SUPERVISOR:" + name)
        _, result = one("fx/p01/" + name + ".result.json")
        need(result["case"] == name and result["candidate_sha256"] == production,
             "REGRESSION_CASE_SOURCE:" + name)
        if name == "locks":
            need(result["tests"] == 4 and result["failures"] == result["errors"] == 0,
                 "REGRESSION_LOCK_NEGATIVES")
        elif name == "replay":
            need(result["observations"]["popen_calls"] == 0
                 and result["observations"]["raw_wait_returns"] == []
                 and result["supervisor_function_return"] == 1
                 and result["existing_sidecars_unchanged"] is True, "REGRESSION_REPLAY")
        else:
            expected = 7 if name == "exit7" else 0
            _, wait = one("fx/p01/" + name + "/.coord/build_exit/B-fixture.ordinary.wait.json")
            need(wait["basis"] == "ORIGINAL_POPEN_WAIT"
                 and type(wait["actual_child_returncode"]) is int
                 and type(result["actual_child_returncode"]) is int
                 and wait["actual_child_returncode"] == result["actual_child_returncode"] == expected
                 and result["observations"]["raw_wait_returns"] == [expected]
                 and all(type(x) is int for x in result["observations"]["raw_wait_returns"])
                 and result["observations"]["popen_calls"] == 1
                 and wait["child_pid"] == result["observations"]["child_pid"],
                 "REGRESSION_ORIGINAL_WAIT:" + name)
    return {"acceptance": receipt_ref, "event": value["broker_acceptance_event"],
            "manifest": value["broker_manifest"], "parent": parent_ref, "suite": suite_ref,
            "production_sha256": production, "cases": sorted(cases),
            "permanent_wait_failure": "UNKNOWN_PRESERVED",
            "scope": "FINITE_BROKER_PYTHON_REGRESSIONS_NOT_MATHEMATICAL_PROOF"}


def canonical_scope(root, scope_ref, checked):

    scope = bound(root, scope_ref, main=True)
    need(scope["schema"] == "R10_CANONICAL_SCOPE_MANIFEST_V1", "SCOPE_SCHEMA")
    registry_ref = io.reference(root, REGISTRY)
    contracts = bound(root, registry_ref)["assets"]
    by_id = {c["asset_id"]: c for c in contracts}
    denominator = scope["denominator"]
    need(len(by_id) == len(contracts) and denominator["registry_ref"] == registry_ref
         and denominator["asset_count"] == len(by_id)
         and len(denominator["asset_ids"]) == len(by_id)
         and set(denominator["asset_ids"]) == set(by_id), "FULL_CURRENT_ASSET_DENOMINATOR")
    partition = scope["partition"]
    need(set(partition) == {"QUALIFIED", "EXCLUDED_WITH_REASON", "FORMAL_UNPAID"},
         "SCOPE_PARTITION_KINDS")
    ids = [x for names in partition.values() for x in names]
    need(len(ids) == len(set(ids)) == len(by_id) and set(ids) == set(by_id),
         "SCOPE_PARTITION_OMISSION_OR_OVERLAP")
    rows = {a["asset_id"]: a for a in scope["assets"]}
    need(len(rows) == len(scope["assets"]) == len(by_id) and set(rows) == set(by_id),
         "SCOPE_ASSET_ROWS")
    debts, qualified, unpaid = [], [], []
    certificates = read_rows_strict(root, "docs/registry/base_certificates.jsonl", "asset_id")
    for index, contract in enumerate(contracts):
        key, row = contract["asset_id"], rows[contract["asset_id"]]
        need(row["contract"] == contract and row["modules"] == contract["modules"]
             and row["declarations"] == contract["declarations"]
             and row["contract_ref"] == {"path": REGISTRY, "json_pointer": "/assets/" + str(index),
                 "record_sha256": io.digest(contract)}, "SCOPE_CURRENT_CONTRACT:" + key)
        if key not in partition["QUALIFIED"]:
            if key in certificates and contract.get("assurance_profile") == PROFILE:
                current = asset_check(root, key, profile=PROFILE,
                    contract_sha256=io.digest(contract),
                    scope_sha256=io.digest(contract.get("accepted_scope")))
                need(current["asset_reuse_ready"] is not True,
                     "CURRENT_QUALIFIED_ASSET_OMITTED:" + key)
            need(type(row["reason_codes"]) is list and bool(row["reason_codes"])
                 and all(type(r) is str and r for r in row["reason_codes"])
                 and row["proof_roots"] == [], "UNPAID_ASSET_REASON:" + key)
            unpaid.append({"asset_id": key, "classification":
                "FORMAL_UNPAID" if key in partition["FORMAL_UNPAID"] else "EXCLUDED_WITH_REASON",
                "reason_codes": row["reason_codes"]})
            continue
        try:
            need(checked is not None, "CURRENT_COLLECTOR_AND_PRODUCER_UNPAID")
            need(set(contract["dependency_asset_ids"]) <= set(partition["QUALIFIED"]),
                 "QUALIFIED_DEPENDENCY_SCOPE_OMITTED")
            verdict = asset_check(root, key, profile=PROFILE,
                contract_sha256=io.digest(contract), scope_sha256=io.digest(contract.get("accepted_scope")))
            need(verdict["asset_reuse_ready"] is True and verdict["blockers"] == []
                 and verdict["current_asset_evidence"]["status"] == VALID, "CURRENT_ASSET_CERTIFICATE:" + json.dumps({
                     "reasons": verdict["current_asset_evidence"].get("reasons", []),
                     "blockers": verdict["blockers"]}, ensure_ascii=False, sort_keys=True))
            inventory = checked["inventory"]
            nodes, edges = inventory["declarations"], inventory["edges"]
            declared = {coverage._name_id(coverage._simple_name(n)) for n in contract["declarations"]}
            need(declared <= set(nodes), "DECLARATIONS_NOT_IN_CURRENT_COLLECTOR")
            assets = {coverage._name_id(coverage._simple_name(n)) for n in contract["asset_declarations"]}
            eligible = set(checked["obligations"]["contract_eligible_roots"])
            proof = assets & set(checked["obligations"]["proof_roots"])
            need(bool(proof) and proof <= eligible and set(row["proof_roots"]) == proof
                 and len(row["proof_roots"]) == len(proof), "CURRENT_QUALIFIED_PROOF_ROOTS")
            consumers = sorted(n for n in eligible - assets if set(edges[n]["body"]) & proof)
            need(bool(consumers), "REAL_DOWNSTREAM_PROOF_BODY_CONSUMER_ABSENT")
            qualified.append({"asset_id": key, "contract_sha256": io.digest(contract),
                "accepted_scope": verdict["accepted_scope"], "proof_roots": sorted(proof),
                "consumer_edges": [{"consumer": n, "used_roots": sorted(set(edges[n]["body"]) & proof)}
                                   for n in consumers],
                "current_asset_evidence": verdict["current_asset_evidence"]})
        except ERRORS as exc:
            debts.append({"code": "CURRENT_ASSET_UNPAID", "asset_id": key, "detail": str(exc)})
    if not qualified:
        debts.append({"code": "QUALIFIED_CANONICAL_SUBSET_EMPTY",
                      "detail": "No registered asset has both current public asset qualification and observed eligible proof/consumer roots."})
    return {"manifest": scope_ref, "registry": registry_ref, "partition": partition,
            "qualified_assets": qualified, "unpaid_assets": unpaid}, debts


def evaluate(root, conn, value):
    """Call actual public producers; request booleans are not accepted inputs."""
    debts, components, checked = [], {}, None
    try:
        components["broker_regressions"] = regressions(root, conn, value)
    except ERRORS as exc:
        debts.append({"code": "BROKER_REGRESSION_UNPAID", "detail": str(exc)})
    try:
        need(value["policy"] is not None and value["evidence"] is not None,
             "CURRENT_MAIN_POLICY_AND_COLLECTOR_EXECUTION_REQUIRED")
        checked = validate_direct_coverage(root, value["policy"], value["evidence"])
        need(checked["schema"] == "ARCH2_DIRECT_COVERAGE_RESULT_V1"
             and checked["same_request_currentness_revalidated"] is True,
             "CURRENT_PUBLIC_COVERAGE_RESULT")
        # This public call transitively consumes accepted_recovery_producer,
        # original wait/exit, selected imports, empty-kernel replay and axioms.
        components["direct_coverage"] = {k: checked[k] for k in (
            "policy", "Main_approval_index", "execution_acceptance", "evidence",
            "collector_result", "collector_event", "companion_implementation",
            "current_subject_sha256", "static_inputs_sha256", "scope_sha256",
            "native_identity_scope", "runtime_qualified", "baseline_qualified",
            "semantic_status", "ordinary_trust", "source_binary_equivalence_proved",
            "all_runtime_inputs_bound", "complete_trace_contract_satisfied")}
    except ERRORS as exc:
        checked = None
        debts.append({"code": "CURRENT_PRODUCER_COLLECTOR_UNPAID", "detail": str(exc)})
    try:
        components["canonical_scope"], scope_debts = canonical_scope(root, value["scope"], checked)
        debts.extend(scope_debts)
    except ERRORS as exc:
        debts.append({"code": "FULL_CANONICAL_SCOPE_UNPAID", "detail": str(exc)})
    return {"schema": RESULT, "decision": "ARCH2_FINAL_ACCEPTED" if not debts else "ARCH2_REFUSED",
            "scope_kind": "CURRENT_QUALIFIED_REGISTERED_ASSET_SUBSET",
            "components": components, "unpaid": debts,
            "ARCH7_FINAL_ACCEPTED": False, "P02_FULLY_CERTIFIED": False,
            "stage_transition": "NONE",
            "assurance_boundary": "Protected Main, ordinary OS, pinned Lean kernel; upstream runtime limits preserved. No global asset/S/L3 certification."}


def issue(root, request_ref, authorization_id):
    root = root.resolve()
    value = request_value(root, request_ref)
    with closing(io._open_db(root)) as conn:
        auth = authority(root, conn, value, request_ref, authorization_id, datetime.now(timezone.utc))
        decision = evaluate(root, conn, value)
    # Re-run the same real consumers before accepting; a stored success dict is
    # never sufficient. Refusals need only current request/authority revalidation.
    if decision["decision"] == "ARCH2_FINAL_ACCEPTED":
        with closing(io._open_db(root)) as conn:
            need(evaluate(root, conn, value) == decision, "EVIDENCE_CHANGED_BEFORE_ISSUE")
    with closing(io._open_db(root, writable=True)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            need(request_value(root, request_ref) == value, "REQUEST_CHANGED")
            need(authority(root, conn, value, request_ref, authorization_id,
                           datetime.now(timezone.utc)) == auth, "AUTHORIZATION_CHANGED")
            decision.update(request=request_ref, authorization=auth,
                            execution_context=value["execution_context"],
                            issued_at_utc=datetime.now(timezone.utc).isoformat(),
                            implementation_refs=value["implementation_refs"])
            receipt = io._write_new(root, value["output"], decision)
            identity = value["execution_context"]
            payload = {"kind": RESULT, "decision": decision["decision"], "receipt": receipt,
                       "request": request_ref, "authorization": auth,
                       "scope_kind": decision["scope_kind"], "stage_transition": "NONE"}
            cursor = conn.execute("INSERT INTO events(ts,event_type,task_id,run_id,agent,payload) "
                "VALUES(?,?,?,?,?,?)", (decision["issued_at_utc"], "PROGRESS",
                    identity["task_id"], identity["run_id"], "main",
                    json.dumps(payload, ensure_ascii=False, sort_keys=True)))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return {**decision, "receipt": receipt, "event_id": cursor.lastrowid}


def cmd_arch2_acceptance(args):
    if not require_main_actor(args, "ARCH2_ACCEPTANCE"):
        return 1
    try:
        root = Path(args.root).resolve()
        need(Path(args.db).resolve() == (root / ".coord/state.sqlite").resolve(), "CANONICAL_DB_ONLY")
        need(type(args.request) is str and args.request.startswith(MAIN), "PROTECTED_MAIN_REQUEST_REQUIRED")
        request_ref = io.reference(root, args.request)
        result = issue(root, request_ref, args.authorization_event)
        emit(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0 if result["decision"] == "ARCH2_FINAL_ACCEPTED" else 1
    except ERRORS as exc:
        emit_err("ARCH2_ACCEPTANCE_REFUSED=" + str(exc))
        return 1
