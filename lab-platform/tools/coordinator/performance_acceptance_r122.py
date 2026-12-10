"""Current qualification, single report ContextVar and Main issuance/CLI.

Original evidence literals and rejection logic are preserved; no native work runs on import.
"""

from __future__ import annotations

from core import CLAIM_FAIL
from contextvars import ContextVar
from pathlib import Path
from scoped_paid_windows_change_bindings_r12 import Reader
import core as _static_core
from contextlib import contextmanager
from core import emit
from core import emit_err
import strict_evidence_io as io
from core import now_iso
import os
import sys
import planning_input_paths as _current_planning
import build_input_manifest as _current_sources
import scoped_native_runtime as _current_runtime
import re
from core import require_main_actor
import sqlite3
from core import transaction_actor
from performance_native_records import ORDINARY_INPUTS, PARENT_INPUTS
from performance_native_records import (
    BASELINE,
    CONTRACTS,
    FROZEN_CONTRACTS,
    Inputs,
    MAIN,
    REGISTRY,
    RESERVE,
    Refused,
    SOURCES03,
    SQL_BUILD_INDEX,
    SQL_FINISHED_BUILD_EVENTS,
    SQL_ORIGINAL_CLAIM,
    SQL_ORIGINAL_LEASE,
    SQL_ORIGINAL_OUTBOX,
    SQL_PAID_PASSES,
    canonical,
    contention,
    digest,
    exact,
    guard_report_number,
    guards,
    historical_pairs,
    need,
    rollback_and_recovery,
    versions,
    windows,
)
from performance_measurement_evidence import (
    cross_grants,
    l4_closure,
)
import performance_native_records as _records
import performance_measurement_evidence as _measurements

REQUEST = MAIN + "acceptance_request01.json"

AUTHORITY = "r122_main_performance_authority_v1"

_REPORT = ContextVar("perf_r122_read_only_report",default=None)

SCHEMA = "R122_MAIN_PERFORMANCE_ISSUE_V1"

MODULE = "tools/coordinator/performance_acceptance_r122.py"

PLAN = "docs/exec-plans/active/2026-11-22-performance-first-p02-paper-reproducibility.md"

VERSIONS = (MODULE, PLAN, "docs/requirements/USER_REQUIREMENTS.md", "config/coordinator.toml",
            "lean-toolchain", "lake-manifest.json", "lakefile.toml") + tuple(
    "tools/coordinator/" + s + ".py" for s in (
        "tasks", "stage_policy", "builds", "transactions", "lean_resource_lock",
        "performance_resource_scheduling_r122", "scoped_paid_windows_change_bindings_r12",
        "scoped_leaf_producer_r12", "scoped_l4_read_snapshot_r122", "basis_portfolio", "theorem_tree_lineage",
        "asset_original_frontier_r12", "asset_extension_context_r12", "build_runner", "build_resources",
        "bounded_paid_input_batch_r122", "archived_review_authority", "main_cli", "store", "core",
        "arch2_replay_settlement", "fresh_artifact", "operations", "full_build_guard_r12",
        "scoped_parent_setup_r12", "scoped_original_marked_inputs_r12", "asset_math_io", "ancestor_kernel", "coord",
        "asset_semantics_v2", "prelaunch_native_recovery_r12", "worker_protocol", "task_state", "resume_readiness", "theorem_tree_leaf", "scoped_publication_setup_read_r122"))
VERSIONS += (PARENT_INPUTS,ORDINARY_INPUTS)

ERRORS = (KeyError, IndexError, StopIteration, OSError, TypeError, ValueError, sqlite3.Error)

VERSIONS = tuple(dict.fromkeys((*VERSIONS,*("tools/coordinator/"+name+".py" for name in SOURCES03))))


VERSIONS = (*VERSIONS, "tools/coordinator/performance_native_records.py",
            "tools/coordinator/performance_measurement_evidence.py")


def context(root, conn):
    db = dict((r[1], r[2]) for r in conn.execute("PRAGMA database_list")).get("main")
    need(root.resolve() / MODULE == Path(__file__).resolve() and db
         and Path(db).resolve() == root.resolve() / ".coord/state.sqlite", "INSTALLED_PROJECT_AND_DB_REQUIRED")
    for module, filename in ((_records, "performance_native_records.py"),
                             (_measurements, "performance_measurement_evidence.py")):
        expected = root.resolve() / "tools/coordinator" / filename
        spec = getattr(module, "__spec__", None)
        need(spec is not None and spec.origin and Path(spec.origin).resolve() == expected
             and Path(module.__file__).resolve() == expected,
             "INSTALLED_PERFORMANCE_OWNER_REQUIRED:" + filename)
    need(Inputs is _records.Inputs and Refused is _records.Refused,
         "PERFORMANCE_INPUT_OWNER_SPLIT")


def rows_by_asset(rows):
    indexed = {r["asset_id"]:r for r in rows}
    need(len(rows) == len(indexed), "DUPLICATE_ASSET_ROW")
    return indexed


def certificate_rows(root):
    return rows_by_asset([io.exact_json(line) for line in io.read_bytes(root,REGISTRY).splitlines()
                          if line.strip() and not line.lstrip().startswith(b"#")])


def selected_asset_versions(inputs, certificate):
    root = inputs.root
    frozen = io.exact_json(io.read_bytes(root,FROZEN_CONTRACTS))
    raw = io.read_bytes(root,CONTRACTS)
    current = io.exact_json(raw)
    old, now, paid = rows_by_asset(frozen["assets"]), rows_by_asset(current["assets"]), certificate_rows(root)
    need(paid.get(certificate["asset_id"]) == certificate and current["schema"] == frozen["schema"],
         "REGISTERED_SELECTED_ASSET")
    pending, selected = [certificate["asset_id"]], {}
    while pending:
        key = pending.pop()
        if key in selected:
            continue
        expected = digest(canonical(old[key]))
        need(digest(canonical(now[key])) == expected and key in paid, "SELECTED_ASSET_CONTRACT_OR_PARENT:" + key)
        record = paid[key]
        value = inputs.bound(record["acceptance"])
        need(value["asset_id"] == key and value["contract_sha256"] == expected,"SELECTED_CERTIFICATE_SOURCE:" + key)
        selected[key] = {"contract":expected,"certificate":digest(canonical(record))}
        pending.extend(old[key].get("dependency_asset_ids", []))
    return {"rows":selected,"schema":current["schema"],"portfolio":{"path":CONTRACTS,"bytes":len(raw),"sha256":digest(raw)}}


def check_selected_assets(root, snapshot, reader):
    selected = snapshot["selected_assets"]
    registered = certificate_rows(root)
    need(all(k in registered and digest(canonical(registered[k])) == v["certificate"] for k,v in selected["rows"].items()),
         "CONDITIONAL_CERTIFICATE_OR_DEPENDENCY_CHANGED")
    plain = io._plain(root,CONTRACTS)
    if reader and CONTRACTS in snapshot["checkpoints"] and plain.stat().st_nlink == 1:
        actual = reader.read(plain)
        if actual == selected["portfolio"]:
            return
    # The portfolio version advanced. Authenticate only the original selected
    # contracts in the updated document; unrelated new registrations are legal.
    current = io.exact_json(io.read_bytes(root,CONTRACTS))
    now = rows_by_asset(current["assets"])
    need(current["schema"] == selected["schema"] and
         all(k in now and digest(canonical(now[k])) == v["contract"] for k,v in selected["rows"].items()),
         "SELECTED_ASSET_CONTRACT_OR_PARENT_CHANGED")


def evaluate(root, conn, payload):
    context(root, conn)
    if type(payload) is dict and payload.get("profile") == _measurements.CURRENT_PROFILE:
        return evaluate_current(root, conn, payload)
    exact(payload, {"authorization_event","request"}, "PERFORMANCE_REQUEST_AND_MAIN_AUTHORIZATION_REQUIRED")
    ref = payload["request"]
    need(ref["path"] == REQUEST, "CANONICAL_PROTECTED_PERFORMANCE_REQUEST")
    inputs = Inputs(root, conn)
    request = inputs.commitment(payload["authorization_event"], "R122_PERFORMANCE_ISSUE_AUTHORIZED", ref)
    exact(request, {"schema","versions","cross_grants","l4","guards"}, "COMPLETE_PERFORMANCE_REQUEST_REQUIRED")
    need(request["schema"] == SCHEMA, "PERFORMANCE_ISSUE_SCHEMA")
    versions(inputs, request["versions"], VERSIONS)
    policy = inputs.raw("config/coordinator.toml").decode("utf-8-sig")
    for name, value in (("LAKE_MAX_CAPACITY",1),("MAX_ACTIVE_WORKERS",10),("RESERVE_PHYSICAL_BYTES",RESERVE)):
        need(re.findall(r"^\s*"+name+r"\s*=\s*(\d+)\s*(?:#.*)?$", policy, re.M) == [str(value)], "RESOURCE_POLICY:" + name)
    need("REQ-FPG-041" in inputs.raw(PLAN).decode("utf-8-sig"), "PERFORMANCE_PLAN")
    for section in ("cross_grants","l4","guards"):
        exact(request[section], {"event_id","evidence"}, "MAIN_PHASE_EVIDENCE:" + section)
        need(request[section]["event_id"] < payload["authorization_event"], "AUTHORIZATION_PREDATES_PHASE")
    rollback_and_recovery(inputs)
    contention(inputs)
    pairs = historical_pairs(inputs)
    cross_grants(inputs, request["cross_grants"], pairs)
    certificate = l4_closure(inputs, request["l4"])
    guards(inputs, request["guards"])
    windows(inputs)
    protected_assets = selected_asset_versions(inputs, certificate)
    return {"schema":SCHEMA,"selected_assets":protected_assets, "request":payload, "files":inputs.files, "rows":inputs.rows,
            "conditional_certificate":certificate, "issuer_project":str(root.resolve()), "stage":"P02_MATH_ONLY", "version":digest(canonical(request["versions"]))}


def sealed_checkpoints(root, refs):
    # Trust the installed, source-bound R12 NTFS close-journal reader, which opens
    # canonical files with no write/delete sharing and falls back to exact SHA.
    if os.name != "nt":
        return {}
    reader = Reader(root, seeding=True)
    for path, ref in refs.items():
        plain = io._plain(root, path)
        if ref["bytes"] >= 65536 and plain.stat().st_nlink == 1:
            need(reader.read(plain) == ref, "LARGE_INPUT_CHANGED_DURING_SEAL:" + path)
    return reader.tokens


def _checked_current_policy(root, verify, snapshot, vector):
    reference = snapshot["current_policy"]
    exact(reference, {"path", "bytes", "sha256"}, "CURRENT_POLICY_ARCHIVE_REFERENCE")
    request = verify.bound(snapshot["request"]["request"])
    measurement = verify.bound(request["measurement"]["evidence"])
    need(measurement["files"]["sources.json"] == snapshot["current_sources"]
         and measurement["files"]["policy-before.toml"] == reference
         and reference["path"] == snapshot["current_sources"]["path"].rsplit("/", 1)[0] + "/policy-before.toml"
         and snapshot["files"].get(reference["path"]) == reference, "CURRENT_POLICY_ARCHIVE_BINDING")
    raw = verify.raw(reference["path"], reference)
    _records.check_current_source_vector(root, vector, policy_before=raw)
    measured = vector["policy"]
    need(reference["sha256"] == measured["sha256"] and reference["bytes"] == measured["bytes"],
         "CURRENT_POLICY_ARCHIVE_BYTES")
    return {"path": "config/coordinator.toml", "sha256": measured["sha256"], "bytes": measured["bytes"]}


def unchanged(root, conn, snapshot):
    # The legacy route remains raw-exact. A new policy-bound route owns a fresh
    # protected read interval through every source/file/SQL/asset check and close.
    verify = Inputs(root, conn)
    if snapshot["schema"] == _measurements.CURRENT_ISSUE_SCHEMA:
        vector = verify.bound(snapshot["current_sources"])
        if vector["schema"] == _records.CURRENT_SOURCE_SCHEMA:
            with _current_source_window(root):
                policy_reference = _checked_current_policy(root, verify, snapshot, vector)
                return _unchanged_inputs(root, conn, snapshot, verify, policy_reference)
        need("current_policy" not in snapshot, "CURRENT_LEGACY_POLICY_RAW_REQUIRED")
        _records.check_current_source_vector(root, vector)
    return _unchanged_inputs(root, conn, snapshot, verify, None)


def _unchanged_inputs(root, conn, snapshot, verify, policy_reference):
    pins = snapshot.get("checkpoints", {})
    # Authenticate the change-reader code with plain SHA before executing it.
    reader_path = "tools/coordinator/scoped_paid_windows_change_bindings_r12.py"
    verify.raw(reader_path,snapshot["files"][reader_path])
    reader = None
    if pins and os.name == "nt":
        reader = Reader(root, paid=pins)
    ordinary_bytes = 0
    for path, ref in snapshot["files"].items():
        plain = io._plain(root,path)
        if policy_reference is not None and path == "config/coordinator.toml":
            need(ref == policy_reference, "CURRENT_POLICY_SNAPSHOT_REFERENCE")
            ordinary_bytes += _current_sources.read_file(plain, limit=2 * 1024**2)[1]["bytes"]
        elif reader and path in pins and plain.stat().st_nlink == 1:
            need(reader.read(plain) == ref, "SEALED_INPUT_CHANGED:" + path)
        elif path != reader_path:
            verify.raw(path, ref)
            ordinary_bytes += ref["bytes"]
    # The only query strings permitted are the indexed read templates used by Inputs above.
    sqls = {SQL_PAID_PASSES, SQL_BUILD_INDEX, SQL_FINISHED_BUILD_EVENTS, SQL_ORIGINAL_LEASE, SQL_ORIGINAL_CLAIM, SQL_ORIGINAL_OUTBOX, "SELECT value FROM meta WHERE key=?", "SELECT * FROM events WHERE event_id=?", "SELECT * FROM builds WHERE build_id=?",
            "SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED' ORDER BY event_id",
            "SELECT lease_id,run_id,worker_id,state,invalidation_reason,fencing_generation "
            "FROM worker_leases WHERE task_id=? AND fencing_generation=0 AND invalidation_reason='QUARANTINED_RECOVERY_STALE'"}
    for key, expected in snapshot["rows"].items():
        sql, args = io.exact_json(key)
        need(sql in sqls and type(args) is list and len(args) == 1, "UNEXPECTED_AUTHORITY_ROW")
        verify.query(sql, tuple(args))
        need(verify.rows[key] == expected, "VERSIONED_DATABASE_INPUT_CHANGED")
    check_selected_assets(root,snapshot,reader)
    return {"ordinary_bytes":ordinary_bytes+snapshot["files"][reader_path]["bytes"],
            "journal_reader":reader.metrics() if reader else {}}


def _refresh_portfolio(conn, old, current):
    # Only called inside the Main issuer's IMMEDIATE transaction, after complete
    # validation. Preserve the original decision and its evidence digest.
    original = old["verified"]
    need(original["selected_assets"]["rows"] == current["selected_assets"]["rows"], "REFRESH_CANNOT_CHANGE_SCOPE")
    version = current["selected_assets"]["portfolio"]
    if version == original["selected_assets"]["portfolio"] or CONTRACTS not in current["checkpoints"]:
        return
    key = AUTHORITY + ":portfolio"
    row = conn.execute("SELECT value FROM meta WHERE key=?",(key,)).fetchone()
    if row:
        prior = io.exact_json(row[0])
        if prior["record"]["authority_event"] == old["event_id"] and prior["record"]["portfolio"] == version:
            return
    record = {"authority_event":old["event_id"],"version":original["version"],"portfolio":version,
              "selected_rows":digest(canonical(original["selected_assets"]["rows"])),
              "checkpoint":current["checkpoints"][CONTRACTS]}
    event_id = conn.execute("INSERT INTO events(ts,event_type,agent,payload) VALUES(?,?,?,?)",
                (now_iso(),"PERF_PORTFOLIO_CONTINUITY","main",canonical(record).decode())).lastrowid
    conn.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key,canonical({"event_id":event_id,"record":record}).decode()))


def _current_portfolio_snapshot(conn, envelope):
    body = envelope["verified"]
    row = conn.execute("SELECT value FROM meta WHERE key=?",(AUTHORITY+":portfolio",)).fetchone()
    if not row:
        return body
    refresh = io.exact_json(row[0])
    record = refresh["record"]
    if record["authority_event"] != envelope["event_id"]:
        return body
    receipt = conn.execute("SELECT event_type,agent,payload FROM events WHERE event_id=?",(refresh["event_id"],)).fetchone()
    need(receipt and receipt[0] == "PERF_PORTFOLIO_CONTINUITY" and receipt[1] == "main" and
         io.exact_json(receipt[2]) == record and record["version"] == body["version"]
         and record["selected_rows"] == digest(canonical(body["selected_assets"]["rows"]))
         and record["portfolio"]["path"] == CONTRACTS and record["portfolio"]["sha256"] == record["checkpoint"]["sha256"],
         "PORTFOLIO_CONTINUITY_RECEIPT")
    selected = dict(body["selected_assets"],portfolio=record["portfolio"])
    checkpoints = dict(body["checkpoints"],**{CONTRACTS:record["checkpoint"]})
    return dict(body,selected_assets=selected,checkpoints=checkpoints)


@contextmanager
def read_only_report(root, conn):
    """Reuse one checked snapshot in a single read-only planner/report cursor."""
    need(conn.execute("PRAGMA query_only").fetchone()[0] == 1, "REPORT_REQUIRES_QUERY_ONLY_CONNECTION")
    root = Path(root).resolve()
    bound = _REPORT.get()
    if bound is not None and bound[:2] == (root,conn):
        yield
        return
    owned = not conn.in_transaction
    if owned:
        conn.execute("BEGIN")
    try:
        decision = validated_performance_authority(root,conn)
        token = _REPORT.set((root,conn,decision))
        try:
            yield
        finally:
            _REPORT.reset(token)
    finally:
        if owned and conn.in_transaction:
            conn.rollback()


def validated_performance_authority(root, conn):
    try:
        report = _REPORT.get()
        if report is not None and report[:2] == (Path(root).resolve(),conn) and conn.in_transaction and conn.execute("PRAGMA query_only").fetchone()[0] == 1:
            return dict(report[2]) if report[2] else None
        # A fresh project or an arbitrary event costs just one indexed lookup.
        row = conn.execute("SELECT value FROM meta WHERE key=?", (AUTHORITY,)).fetchone()
        if not row:
            return None
        context(Path(root), conn)
        envelope = io.exact_json(row[0])
        body = envelope["verified"]
        if body["schema"] == _measurements.CURRENT_ISSUE_SCHEMA:
            return current_authority(root, conn, envelope)
        need(body["schema"] == SCHEMA and body["issuer_project"] == str(Path(root).resolve()) and
             body["stage"] == "P02_MATH_ONLY" and set(VERSIONS) <= set(body["files"]) and
             {REQUEST,BASELINE,MAIN+"verified_complete_l4_validate_baseline01.json",MAIN+"cross_grant_observations01.json"}
             <= set(body["files"]), "INCOMPLETE_VERIFIED_DECISION")
        primary = Inputs(Path(root),conn)
        request = primary.commitment(body["request"]["authorization_event"],"R122_PERFORMANCE_ISSUE_AUTHORIZED",
                                     body["request"]["request"])
        guard = request["guards"]["evidence"]
        need(guard_report_number(guard["path"]) is not None and body["files"].get(guard["path"]) == guard,
             "INCOMPLETE_VERIFIED_DECISION")
        need(body["request"]["request"]["path"] == REQUEST and digest(canonical(request["versions"])) == body["version"],
             "SOURCE_VERSION_OR_MAIN_AUTHORITY_CHANGED")
        checksum = digest(canonical(body))
        event = conn.execute("SELECT event_type,agent,task_id,run_id,build_id,object_id,payload FROM events WHERE event_id=?",
                             (envelope["event_id"],)).fetchone()
        need(event and tuple(event[:6]) == ("PERF_ACCEPTED","main","","","","")
             and io.exact_json(event[6]) == {"kind":SCHEMA,"evidence_sha256":checksum,"request":body["request"],
                                              "version":body["version"]}, "UNBOUND_PERFORMANCE_EVENT")
        unchanged(Path(root), conn, _current_portfolio_snapshot(conn,envelope))
        return {"event_id":envelope["event_id"], "evidence_sha256":checksum}
    except ERRORS:
        return None


def issue(root, conn, payload):
    need(not conn.in_transaction, "ISSUE_NEEDS_FRESH_CONNECTION")
    verified = evaluate(root, conn, payload)
    verified["checkpoints"] = sealed_checkpoints(root, dict(verified["files"], **{CONTRACTS:verified["selected_assets"]["portfolio"]}))
    checksum = digest(canonical(verified))
    conn.execute("BEGIN IMMEDIATE")
    try:
        unchanged(root, conn, verified)
        existing = conn.execute("SELECT value FROM meta WHERE key=?", (AUTHORITY,)).fetchone()
        if existing:
            old = io.exact_json(existing[0])
            if (old["verified"]["version"] == verified["version"] and old["verified"]["request"] == payload
                    and validated_performance_authority(root,conn)):
                _refresh_portfolio(conn,old,verified)
                conn.commit()
                return old["event_id"]
            # An original same-version decision cannot be repaid by relabeling a request.
            need(old["verified"]["version"] != verified["version"], "CONFLICTING_SAME_VERSION_PERFORMANCE_DECISION")
        event_payload = {"kind":verified["schema"],"evidence_sha256":checksum,"request":payload,"version":verified["version"]}
        now_iso = _static_core.now_iso
        event_id = conn.execute("INSERT INTO events(ts,event_type,agent,payload) VALUES(?,?,?,?)",
            (now_iso(),"PERF_ACCEPTED","main",canonical(event_payload).decode())).lastrowid
        record = canonical({"event_id":event_id,"verified":verified}).decode()
        conn.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (AUTHORITY,record))
        conn.commit()
        return event_id
    except BaseException:
        conn.rollback()
        raise


def cmd_performance_event(args, payload):
    from contextlib import closing
    try:
        need(require_main_actor(args, "PERF_ACCEPTED") and transaction_actor(args) == "main",
             "MAIN_CONTROL_PLANE_AND_ACTOR_REQUIRED")
        need(not any(getattr(args, name, "") for name in ("task_id","run_id","build_id","object_id")) and
             getattr(args,"agent","") in ("",None,"main"), "ISSUER_OWNS_EVENT_IDENTITY")
        root = Path(args.root).resolve()
        need(Path(args.db).resolve() == root / ".coord/state.sqlite" and root / MODULE == Path(__file__).resolve(),
             "CANONICAL_DB_AND_INSTALLED_ISSUER")
        # A missing request must not create a database or run connect() recovery maintenance.
        required = {"profile", "authorization_event", "request"} if type(payload) is dict and payload.get("profile") == _measurements.CURRENT_PROFILE else {"authorization_event", "request"}
        exact(payload, required, "PERFORMANCE_REQUEST_AND_MAIN_AUTHORIZATION_REQUIRED")
        need((root / ".coord/state.sqlite").is_file(), "NO_PROJECT_DATABASE")
        with closing(sqlite3.connect(root/".coord/state.sqlite", timeout=3, isolation_level=None)) as conn:
            conn.row_factory = sqlite3.Row
            event_id = issue(root, conn, payload)
        emit("EVENT_OK TYPE=PERF_ACCEPTED EVENT_ID=" + str(event_id))
        return 0
    except ERRORS as exc:
        emit_err("PERF_ACCEPTED_REFUSED=" + str(exc))
        return CLAIM_FAIL


def _evaluate_current_observation(root, conn, payload):
    exact(payload, {"profile", "authorization_event", "request"}, "CURRENT_PERFORMANCE_REQUEST")
    need(payload["profile"] == _measurements.CURRENT_PROFILE, "CURRENT_PERFORMANCE_PROFILE")
    inputs = Inputs(root, conn)
    request = inputs.commitment(payload["authorization_event"], _measurements.CURRENT_ISSUE_AUTH, payload["request"])
    exact(request, {"schema", "measurement", "guards"}, "CURRENT_COMPLETE_PERFORMANCE_EVIDENCE")
    need(request["schema"] == _measurements.CURRENT_ISSUE_SCHEMA, "CURRENT_ENGINEERING_SCHEMA")
    for phase in ("measurement", "guards"):
        need(request[phase]["event_id"] < payload["authorization_event"], "CURRENT_ISSUE_AUTHORITY_ORDER")
    tx, sources_ref, metrics, profile = _measurements.current_l4_evidence(inputs, request["measurement"])
    vector = inputs.bound(sources_ref)
    guards_checked = current_guard_evidence(inputs, request["guards"], vector)
    selected, contract, certificate = _measurements.current_selected_assets(inputs, tx)
    measurement = inputs.bound(request["measurement"]["evidence"])
    original, _ = _measurements.current_transaction(inputs, measurement["original_transaction"])
    comparison = _measurements.current_full_comparison(inputs, original, metrics, profile)
    native = _measurements.current_native_cost(inputs, contract, certificate)
    inputs.raw("tools/coordinator/scoped_paid_windows_change_bindings_r12.py")
    version = digest(canonical({"schema": request["schema"], "sources": vector, "assets": selected["rows"]}))
    return {"schema": request["schema"], "selected_assets": selected, "request": payload,
            "files": inputs.files, "rows": inputs.rows, "conditional_certificate": certificate,
            "issuer_project": str(root.resolve()), "stage": "P02_MATH_ONLY", "version": version,
            "current_sources": sources_ref, "comparison": comparison, "paid_native": native,
            **({"current_policy": measurement["files"]["policy-before.toml"]}
               if vector["schema"] == _records.CURRENT_SOURCE_SCHEMA else {}),
            "guards": guards_checked, "mathematical_authority": False,
            "authority_scope": "Engineering performance and dispatch only; every mathematical consumer revalidates independently"}


def current_authority(root, conn, envelope):
    body = envelope["verified"]
    need(body["schema"] == _measurements.CURRENT_ISSUE_SCHEMA
         and body["issuer_project"] == str(Path(root).resolve()) and body["stage"] == "P02_MATH_ONLY"
         and body["mathematical_authority"] is False, "CURRENT_ENGINEERING_AUTHORITY_SCOPE")
    primary = Inputs(Path(root), conn)
    request = primary.commitment(body["request"]["authorization_event"], _measurements.CURRENT_ISSUE_AUTH,
                                 body["request"]["request"])
    need(body["request"]["profile"] == _measurements.CURRENT_PROFILE
         and request["schema"] == body["schema"]
         and body["files"].get(body["request"]["request"]["path"]) == primary.files[body["request"]["request"]["path"]],
         "CURRENT_MAIN_ISSUE_AUTHORITY_CHANGED")
    vector = primary.bound(body["current_sources"])
    expected_version = digest(canonical({"schema": request["schema"], "sources": vector,
                                        "assets": body["selected_assets"]["rows"]}))
    need(expected_version == body["version"], "CURRENT_ENGINEERING_VERSION")
    for phase, kind in (("measurement", _measurements.CURRENT_OBSERVATION_KIND),
                        ("guards", "R141_CURRENT_GUARDS_OBSERVED")):
        value = request[phase]
        primary.commitment(value["event_id"], kind, value["evidence"])
        need(value["event_id"] < body["request"]["authorization_event"]
             and body["files"].get(value["evidence"]["path"]) == primary.files[value["evidence"]["path"]],
             "CURRENT_PHASE_CHANGED")
    checksum = digest(canonical(body))
    event = conn.execute("SELECT event_type,agent,task_id,run_id,build_id,object_id,payload FROM events WHERE event_id=?",
                         (envelope["event_id"],)).fetchone()
    need(event and tuple(event[:6]) == ("PERF_ACCEPTED", "main", "", "", "", "")
         and io.exact_json(event[6]) == {"kind": body["schema"], "evidence_sha256": checksum,
                                        "request": body["request"], "version": body["version"]},
         "CURRENT_UNBOUND_PERFORMANCE_EVENT")
    unchanged(Path(root), conn, _current_portfolio_snapshot(conn, envelope))
    return {"event_id": envelope["event_id"], "evidence_sha256": checksum}


def cmd_current_performance_measure(args):
    try:
        need(require_main_actor(args, "performance-measure") and transaction_actor(args) == "main",
             "MAIN_CONTROL_PLANE_AND_ACTOR_REQUIRED")
        root = Path(args.root).resolve()
        need(Path(args.db).resolve() == root / ".coord/state.sqlite"
             and root / MODULE == Path(__file__).resolve() and (root / ".coord/state.sqlite").is_file(),
             "CANONICAL_INSTALLED_MEASUREMENT")
        path = io._plain(root, str(args.request_file))
        need(path.stat().st_size < 30000, "CURRENT_REQUEST_SIZE")
        ref = {"path": str(args.request_file), "sha256": str(args.request_sha256), "bytes": path.stat().st_size}
        payload = {"authorization_event": args.authorization_event, "request": ref}
        conn = sqlite3.connect(root / ".coord/state.sqlite", timeout=3, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            context(root, conn)
            result = _publish_current_measurement(root, conn, payload)
        finally:
            conn.close()
        emit("CURRENT_PERFORMANCE_MEASUREMENT=" + canonical(result).decode())
        return 0
    except ERRORS as exc:
        emit_err("CURRENT_PERFORMANCE_MEASUREMENT_REFUSED=" + str(exc))
        return CLAIM_FAIL

@contextmanager
def _current_source_window(root):
    need(_measurements._current_native is _records._resource_native, "CURRENT_TERMINAL_OWNER_IDENTITY")
    with _current_planning._planning_scope():
        for module in (sys.modules[__name__], _measurements):
            path = root / "tools/coordinator" / (module.__name__.rsplit(".", 1)[-1] + ".py")
            raw, reference = _current_sources.read_file(path, limit=2 * 1024**2, retain=True)
            _current_runtime.require_reader_implementation(module, path, raw, reference["sha256"])
        _records.current_producer_implementation(root)
        yield


def evaluate_current(root, conn, payload):
    with _current_source_window(root):
        return _evaluate_current_observation(root, conn, payload)


def _publish_current_measurement(root, conn, payload):
    with _current_source_window(root):
        body = _measurements.produce_current_measurement(root, conn, payload)
    # Publish only after the real Main-owned handles and their close checks return.
    body["source_handles_closed"] = True
    folder = body["files"]["intent.json"]["path"].rsplit("/", 1)[0]
    return _records.current_observation_file(root, folder, "measurement.json", body)


def current_guard_attempt(inputs, reference, default_authorization, vector):
    command = inputs.bound(reference)
    authorization = command.get("authorization", default_authorization)
    plan = _measurements.current_guard_plan(inputs, authorization, command["attempt"])
    approved, source = plan["approved"], plan["source"]
    selection = inputs.bound(approved["selection"])
    _records.need(selection["schema"] == "MAIN_CANONICAL_SELECTION_V2", "CURRENT_FROZEN_CANONICAL_PRODUCER")
    if plan["output"] is not None:
        _measurements.current_guard_locations(inputs, reference, command, authorization, plan["output"], approved["installation"])
    _measurements.current_guard_observer(inputs, command, approved, vector, plan)
    attempt = command["attempt"]
    _records.need(type(attempt) is str and re.fullmatch(r"[0-9]{2}", attempt) and int(attempt) > 0
         and command["schema"] == "MAIN_CANONICAL_ORIGINAL_WAIT_V1"
         and command["source"] == approved["source"] and command["selection"] == approved["selection"]
         and command["source_sha256"] == plan["source_sha256"]
         and command["arguments"] == [sys.executable, "-I", "-B", "-X", "utf8", "-c", source["source"], attempt],
         "CURRENT_CANONICAL_ORIGINAL_COMMAND")
    before, after = command["identity_before"], command["identity_after"]
    approved_event, _ = inputs.event(authorization["event_id"], "PROGRESS")
    creation = (before["creation_filetime_before"] - 116444736000000000) / 10**7
    _records.need(io.instant(approved_event["ts"]).timestamp() <= creation
         and io.instant(command["started_at"]).timestamp() <= creation
         and io.instant(command["finished_at"]).timestamp() >= creation, "CURRENT_GUARD_APPROVAL_AFTER_EXECUTION")
    inputs.bound(command["installation"])
    result = inputs.bound(command["result"])
    failed = set(result["failures"]) | set(result["errors"])
    origins = inputs.bound(command["origins"])
    _records.need(result["source_origins_sha256"] == command["origins"]["sha256"], "CURRENT_GUARD_ORIGINS_BINDING")
    for name, ref in selection["module_source_bindings"].items():
        rel = ref["path"]
        archive = selection.get("module_source_archives", {}).get(name)
        if Path(rel).name.startswith("test_"):
            _records.need(type(archive) is dict and archive["path"].startswith("work/session/")
                 and archive["bytes"] == ref["bytes"] and archive["sha256"] == ref["sha256"],
                 "CURRENT_TEST_ARCHIVE_SCOPE")
            original = inputs.raw(archive["path"], archive)
            _records.current_test_archive(inputs.root, name, rel, original, failed)
        else:
            _records.need(archive is None, "CURRENT_PRODUCTION_CANNOT_USE_ARCHIVE")
            inputs.raw(rel, ref)
        rows = [r for r in origins if r[0] == name]
        _records.need(len(rows) == 1 and rows[0][1] == name
             and rows[0][2:5] == [rel, ref["bytes"], ref["sha256"]] and rows[0][5] > 0,
             "CURRENT_CANONICAL_LOADED_SOURCE:" + name)
        if rel.startswith("tools/coordinator/") and not Path(rel).name.startswith("test_"):
            _records.need(vector["code"].get(Path(rel).name) == ref["sha256"], "CURRENT_GUARD_IMPLEMENTATION_CHANGED")
    ids = selection["ids"]
    _records.need(type(ids) is list and ids and len(set(ids)) == len(ids)
         and selection["method_count"] == len(ids) and not selection["function_ids"]
         and result["attempt"] == attempt and result["tests_run"] == len(ids) and result["actual_ids"] == ids
         and result["skipped"] == [] and result["post_errors"] == []
         and result["rc"] == command["returncode"]
         and result["verified_function_codes_before_and_after"] > 0
         and result["actual_module_aliases_before_after"]
         and all(result[k] is True for k in ("production_db_guard_actual_refusal", "host_guard_actual_refusal",
                 "private_write_guard_actual_refusal", "utime_guard_actual_refusal",
                 "extended_production_db_guard_actual_refusal", "extended_private_write_guard_actual_refusal"))
         and _records.unsigned(result["bounded_sqlite_connections"])
         and result["bounded_sqlite_connections"] == result["sqlite_before_close_observations"]
         and 0 <= result["max_observed_sqlite_bytes"] <= result["max_sqlite_bytes"] < 1024**2
         and result["native_processes"] == 0 and result["math_credit"] is False and result["perf_credit"] is False,
         "CURRENT_ACTUAL_CANONICAL_NEGATIVES")
    failed = set(result["failures"]) | set(result["errors"])
    _records.need(failed <= set(ids) and command["returncode"] == (1 if failed else 0), "CURRENT_CANONICAL_ACTUAL_EXIT")
    for key in ("stdout", "stderr"):
        inputs.raw(command[key]["path"], command[key])
    return set(ids), failed, command, result["bounded_sqlite_connections"]


def current_guard_evidence(inputs, phase, vector):
    _records.exact(phase, {"event_id", "evidence"}, "CURRENT_GUARD_PHASE")
    report = inputs.commitment(phase["event_id"], "R141_CURRENT_GUARDS_OBSERVED", phase["evidence"])
    authorization = report["authorization"]
    approved = inputs.commitment(authorization["event_id"], "R141_CURRENT_GUARDS_AUTHORIZED", authorization["evidence"])
    overall = inputs.bound(approved["selection"])
    outcome = inputs.bound(report["outcome"])
    ids = overall["ids"]
    if approved["schema"] == "R141_CURRENT_GUARD_INTENT_V2":
        folder = approved["output"]
        _records.need(phase["evidence"]["path"] == folder + "/canonical-guard-report.json"
             and report["outcome"]["path"] == folder + "/canonical-outcome.json",
             "CURRENT_GUARD_GROUP_LOCATION")
        for field in ("command_result", "installation", "actual_module_origins", "stdout", "stderr"):
            _records.need(outcome[field]["path"].startswith(folder + "/"), "CURRENT_GUARD_GROUP_LOCATION")
    _records.need(authorization["event_id"] < phase["event_id"] and type(ids) is list
         and 15 <= len(ids) <= 40 and len(set(ids)) == len(ids)
         and outcome["schema"] == "MAIN_CANONICAL_OUTCOME_V1"
         and outcome["selection"] == approved["selection"], "CURRENT_DISTINCT_TARGETED_METHODS")
    waited = inputs.bound(outcome["command_result"])
    if waited["schema"] == "MAIN_CANONICAL_ORIGINAL_WAIT_V1":
        references = [outcome["command_result"]]
    else:
        _records.exact(waited, {"schema", "attempts"}, "CURRENT_CANONICAL_WAIT_COLLECTION")
        _records.need(waited["schema"] == "MAIN_CANONICAL_ORIGINAL_WAITS_V1", "CURRENT_CANONICAL_WAIT_COLLECTION")
        references = waited["attempts"]
    _records.need(type(references) is list and 0 < len(references) <= 40
         and len(references) == len(outcome["attempts"]), "CURRENT_CANONICAL_ATTEMPTS")
    passed, executions, connections, pending = set(), 0, 0, set(ids)
    seen_processes = set()
    for index, reference in enumerate(references):
        actual, failed, command, db_count = current_guard_attempt(inputs, reference, authorization, vector)
        if approved["schema"] == "R141_CURRENT_GUARD_INTENT_V2":
            _records.need(command["source"] == approved["source"] and command["observer_source"] == approved["observer"],
                 "CURRENT_GUARD_GROUP_LOCATION")
        process = (command["pid"], command["identity_after"]["creation_filetime_before"])
        _records.need(process not in seen_processes, "CURRENT_DISTINCT_ORIGINAL_GUARD_PROCESS")
        seen_processes.add(process)
        _records.need(command["result"] == outcome["attempts"][index] and command["attempt"] == str(index + 1).zfill(2)
             and actual <= pending and not (actual & passed), "CURRENT_NO_PAID_PASS_REPETITION")
        if index == 0:
            _records.need(actual == set(ids) and command["selection"] == approved["selection"]\
                 and command["source"] == approved["source"] and command["observer_source"] == approved["observer"],\
                 "CURRENT_FIRST_CANONICAL_GROUP")
        passed.update(actual - failed)
        pending.difference_update(actual - failed)
        executions += len(actual)
        connections += db_count
    _records.need(not pending and connections > 0 and len(passed) == outcome["passed_distinct_methods"] == len(ids)
         and executions == outcome["total_method_executions"] and outcome["passing_repeats"] == 0
         and outcome["guard_refusals_actual"] is True and outcome["all_installed_bytes_still_exact"] is True,
         "CURRENT_COMPLETE_CANONICAL_GROUP")
    inputs.bound(outcome["installation"])
    inputs.bound(outcome["actual_module_origins"])
    for name in ("stdout", "stderr"):
        inputs.raw(outcome[name]["path"], outcome[name])
    return {"methods": ids, "original_wait": outcome["command_result"], "source": approved["source"],
            "selection": approved["selection"], "outcome": report["outcome"]}
