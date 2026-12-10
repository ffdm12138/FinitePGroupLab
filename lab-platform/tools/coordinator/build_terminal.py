"""Main retained terminal evidence, qualification, resource recovery and settlement; no launch."""
from __future__ import annotations
from build_evidence_io import _ordinary_lean_need as _terminal_need

from build_intent_policy import _direct_leaf_target
from self0_execution_contract import _self0_command
from p02_four_parent_runner_r12121 import _self0_api
from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
from core import (
    Any, CLAIM_FAIL, Path, PolicyError, TREE_HEALTH_META, datetime, emit_err, hashlib, json,
    now_iso, os, parse_iso, re, sqlite3, sys, timezone,
)
from build_input_guards import (
    _owned_lean_data_api, _OwnedLeanRetainedInputs, _owned_lean_basis_authority,
    _owned_lean_command_profile, _owned_lean_input_guard, _owned_lean_recorded_header,
    _owned_lean_recorded_profile, lean_resource_lock_path,
)
import owned_native_evidence as native_evidence
import legacy_native_evidence as legacy_evidence
import owned_native_records as native_records
import build_intent_policy as intent
from owned_native_records import (
    _ordinary_lean_paths, _owned_lean_paths, _main_killed_json_object,
    _original_build_lock_receipt,
)
from owned_job_evidence import read_resource_interval as _owned_lean_resource_observation
from build_records import refresh_full_waiting, parse_build_argv
import build_input_manifest as input_manifest
import leaf_compilation_evidence as explicit_leaf
import native_data_contracts as data_contracts
import fresh_full_tree as tree
import generation_recovery as recovery
import build_neg_cache as bnc
import build_resources as resources
from fresh_artifact import FRESH_KIND, validate_fresh_result
import lean_resource_lock as lean_lock
from basis_replay import REPLAY_KIND, validate_replay_result
from store import begin_immediate, connect, connect_read_only, emit_event, meta_set, rollback
import theorem_tree_leaf as module_leaf
import scoped_leaf_producer_r12 as legacy_direct
import native_publication_state as publication_state
import scoped_native_runtime as runtime_sources
from build_records import build_exit_path, read_build_exit_file
from build_fingerprint import (
    direct_leaf_provider, ordinary_runtime, owned_runtime, fingerprint_is_bound,
    observe_job_fingerprint,
)

_TERMINAL_PREPARATIONS = ContextVar("main_build_terminal_preparations", default=None)

def _terminal_ledger_snapshot(conn, row):
    events = [dict(r) for r in conn.execute(
        "SELECT * FROM events WHERE build_id=? ORDER BY event_id", (row["build_id"],))]
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)).fetchone()
    owner = dict(task) if task is not None else None
    if owner is not None:
        owner.pop("heartbeat", None)  # Authenticated Main heartbeat consumption may proceed.
    lease = conn.execute("SELECT * FROM worker_leases WHERE lease_id=?", (row["lease_id"],)).fetchone()
    identity = dict(lease) if lease is not None else None
    if identity is not None:
        for field in ("last_heartbeat", "expires_at", "independent_renewals", "progress_watermark"):
            identity.pop(field, None)
    fence = conn.execute("SELECT * FROM task_fencing WHERE task_id=?", (row["task_id"],)).fetchone()
    return {"events": events, "owner": owner, "lease": identity,
            "fence": dict(fence) if fence is not None else None}

def _terminal_current_authority(conn, row, snapshot):
    current = _terminal_ledger_snapshot(conn, row)
    if current["events"] != snapshot["events"]:
        return "TERMINAL_ORIGINAL_GRANT_OR_ACK_CHANGED"
    if any(current[key] != snapshot[key] for key in ("owner", "lease", "fence")):
        return "TERMINAL_CURRENT_OWNER_OR_ATTEMPT_CHANGED"
    owner = current["owner"]
    if (owner is None or owner["owner_run_id"] != row["run_id"]
            or owner["state"] not in {"CLAIMED", "RUNNING"}):
        return "TERMINAL_CURRENT_OWNER_NOT_LIVE"
    if row["lease_id"]:
        lease = conn.execute("SELECT state,expires_at FROM worker_leases WHERE lease_id=?", (row["lease_id"],)).fetchone()
        expiry = parse_iso(str(lease["expires_at"])) if lease is not None else None
        if lease is None or lease["state"] != "ACTIVE" or expiry is None or expiry <= datetime.now(timezone.utc):
            return "TERMINAL_CURRENT_LEASE_EXPIRED"
    return ""

def _terminal_evidence_references(root, row, api):
    """Bound only exact Build sidecars and recursively named receipt refs, never glob history."""
    bid = str(row["build_id"])
    prefix = ".coord/build_exit/" + bid + "."
    paths = _owned_lean_paths(root, bid)
    pending = [p for key, p in paths.items() if key != "retired_lock" and p.is_file()]
    seen, refs, metadata = set(), [], None
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        if len(seen) >= 128:
            raise PolicyError("TERMINAL_EVIDENCE_SET_UNBOUNDED")
        seen.add(path)
        raw, binding = api._ordinary_lean_read(root, path)
        refs.append(binding)
        if path.suffix != ".json":
            continue
        value = api._ordinary_lean_json(raw.decode("utf-8"))
        if path == paths["metadata"]:
            metadata = value
        todo = [value]
        while todo:
            value = todo.pop()
            if type(value) is dict:
                if set(value) == {"path", "bytes", "sha256"} and str(value["path"]).startswith(prefix):
                    pending.append(root / value["path"])
                else:
                    todo.extend(value.values())
            elif type(value) is list:
                todo.extend(value)
    return metadata, refs

def _terminal_explicit_output_references(root, job, subject, metadata):
    """Derive only this Build's fixed staged/published paths, not arbitrary output refs.

    These are candidate file bindings, not native authority. The complete
    terminal reader still joins the actual original wait and Main publication.
    """
    output_ref = metadata["module_artifacts"]
    record = explicit_leaf.read_record(root, output_ref)
    output = explicit_leaf.producer(root, job, subject["module_before"], output_ref,
        metadata["subject_sha256"], record["original_wait"])
    if output["profile"] != subject["command_profile"]:
        raise PolicyError("TERMINAL_EXPLICIT_OUTPUT_PROFILE_CHANGED")
    staged = list(output["outputs"].values())
    published = [{**ref, "path": output["profile"]["published_paths"][key]}
                 for key, ref in output["outputs"].items()]
    publication = input_manifest.root_reference(root, explicit_leaf.paths(root, job["build_id"])["publication"])
    return [output_ref, publication, *staged, *published]

class _BuildTerminalPreparation:
    """Main-local observations plus live original-file handles; never deserialized."""
    def __init__(self, root, db, build_id, rc, execution_observed, process_started, retained_inputs=None):
        self.root, self.db = Path(root).resolve(), Path(db)
        self.rc, self.execution_observed, self.process_started = rc, execution_observed, process_started
        self.active, self.guard_current, self.evidence_current = False, False, False
        self.selection, self.guarded_inputs, self.header_data = None, None, None
        self.observation = {"terminal": False, "child_pid": None, "child_returncode": None,
                            "reason": "MAIN_TERMINAL_PREPARATION_UNAVAILABLE"}
        self.guard_error, self.validation = "", {}
        self.resource_safety = None
        self.retained_inputs = retained_inputs
        conn = connect_read_only(db)
        try:
            row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
            self.row = dict(row) if row is not None else None
            self.ledger = _terminal_ledger_snapshot(conn, row) if row is not None else None
        finally:
            conn.close()

    def retain(self, stack):
        if not self.process_started or self.row is None:
            return
        api = ordinary_runtime(self.root)
        metadata, evidence = _terminal_evidence_references(self.root, self.row, api)
        inputs, certification, header_data, job = [], None, None, None
        if intent.ordinary_monitored(self.row) and type(metadata) is dict:
            subject = metadata.get("subject", {})
            inputs = subject.get("inputs_before", [])
            job = native_records.ordinary_job_context(self.row)
            if metadata.get("schema") in api.OWNED_LEAN_METADATA_SCHEMAS:
                certification = _owned_lean_recorded_profile(self.root, job, subject)
                header_data = _owned_lean_recorded_header(self.root, job, subject)
                if header_data is not None:
                    evidence.append(data_contracts.field(subject, header_data, "workspace"))
        # The canonical resource lock is deliberately excluded: its own release
        # primitive pins the original inode, checks exact bytes and deletes by
        # that handle. Input/evidence guards continue through ledger COMMIT.
        if not evidence:
            raise PolicyError("TERMINAL_EVIDENCE_HANDLES_MISSING")
        stack.enter_context(_owned_lean_input_guard(self.root, evidence))
        self.evidence_current = True
        if self.row["build_kind"] == "LAKE_MODULE" and certification is None and self.rc == 0:
            # Historical readers remain unchanged. A new Main settlement may
            # not cache success whose optional output absence was not retained.
            raise PolicyError("LEGACY_MODULE_OUTPUT_RETENTION_UNSUPPORTED")
        if certification is not None and job["build_kind"] == "LAKE_MODULE" and self.rc == 0:
            output_refs = _terminal_explicit_output_references(self.root, job, subject, metadata)
            stack.enter_context(_owned_lean_input_guard(self.root, output_refs))
        if inputs:
            if self.retained_inputs is not None:
                if type(self.retained_inputs) is not _OwnedLeanRetainedInputs:
                    raise PolicyError("TERMINAL_NATIVE_INPUT_RETENTION_REQUIRED")
                self.selection = self.retained_inputs.claim(self.root, job, inputs, certification, header_data)
                stack.callback(self.retained_inputs.close)
            else:
                # A later Main/reap has no original in-process handles and must
                # perform the existing complete content verification again.
                retained = []
                self.selection = stack.enter_context(_owned_lean_input_guard(self.root, list(inputs),
                    certification=certification, header_data=header_data, job=job,
                    retained=retained if certification is not None or header_data is not None else None))
                if retained:
                    self.retained_inputs = retained[0]
        self.guarded_inputs, self.header_data, self.guard_current = inputs, header_data, True

    def observe(self):
        row = self.row
        if row is None:
            return
        self.fingerprint = observe_job_fingerprint(self.root, row)
        if self.process_started and self.execution_observed:
            if intent.ordinary_monitored(row):
                self.resource_safety = _owned_lean_resource_observation(self.root, row, self.rc)
            reader = terminal_observation if intent.ordinary_monitored(row) else runner_terminal_observation
            self.observation = reader(self.root, row, self.rc)
        if self.guard_error:
            self.observation = dict(self.observation, inputs_current=False)
        if self.rc != 0 or not self.execution_observed:
            return
        kind = str(row["build_kind"] or "")
        validators = _artifact_validators(row)
        if kind in validators:
            try:
                self.validation[kind] = (validators[kind](self.root, row), "")
            except (OSError, ValueError, TypeError, KeyError) as exc:
                self.validation[kind] = (None, type(exc).__name__ + ":" + str(exc))

    def compare(self, conn, row):
        if not self.active or self.row != dict(row):
            return "TERMINAL_PREPARATION_NOT_CURRENT"
        live = conn.execute("SELECT * FROM builds WHERE build_id=?", (row["build_id"],)).fetchone()
        if live is None or dict(live) != self.row or live["state"] != "RUNNING":
            return "TERMINAL_BUILD_COMPARE_AND_SWAP_FAILED"
        return _terminal_current_authority(conn, row, self.ledger)

def _active_terminal_preparation(root, row):
    values = _TERMINAL_PREPARATIONS.get()
    prepared = values.get(str(row["build_id"])) if type(values) is dict else None
    if (type(prepared) is _BuildTerminalPreparation and prepared.active
            and prepared.root == Path(root).resolve() and prepared.row == dict(row)):
        return prepared
    return None

@contextmanager
def prepare_executed_build(root, db, build_id, rc, *, execution_observed=True, process_started=True,
                            retained_inputs=None):
    """All expensive observation precedes the caller's short writer transaction."""
    prepared = _BuildTerminalPreparation(root, db, build_id, rc, execution_observed, process_started,
                                         retained_inputs=retained_inputs)
    values = dict(_TERMINAL_PREPARATIONS.get() or {})
    values[str(build_id)] = prepared
    token = _TERMINAL_PREPARATIONS.set(values)
    with ExitStack() as held:
        prepared.active = True
        try:
            try:
                prepared.retain(held)
            except Exception as exc:
                prepared.guard_error = type(exc).__name__ + ":" + str(exc)[:1000]
            prepared.observe()
            yield prepared
        finally:
            prepared.active = False
            _TERMINAL_PREPARATIONS.reset(token)

@contextmanager
def prepare_finished_builds(root, db):
    conn = connect_read_only(db)
    try:
        rows = [dict(row) for row in conn.execute("SELECT * FROM builds WHERE state='RUNNING'")]
    finally:
        conn.close()
    with ExitStack() as held:
        for row in rows:
            rc = read_build_exit_file(build_exit_path(db, row["build_id"]))
            if type(rc) is not int and intent.ordinary_monitored(row):
                safety = _owned_lean_resource_observation(root, row)
                if safety["resource_terminal"]:
                    rc = safety["actual_supervisor_exit_code"]
            if type(rc) is int:
                held.enter_context(prepare_executed_build(root, db, row["build_id"], rc))
        yield

_OWNED_RESOURCE_PREP = "MAIN_PREPARED_OWNED_JOB_RESOURCE_FAILURE_V1"

_OWNED_RESOURCE_DONE = "MAIN_COMPLETED_OWNED_JOB_RESOURCE_FAILURE_V1"

def _owned_lean_prepare_resource_failure(conn, root, row, supervisor_rc, strict_reason):
    """Commit FAILED resource accounting first; leave the original lock intact.

    The caller commits this existing-ledger transaction. Only a subsequent
    transaction can retire the exact acquired inode. Unknown leaf rc stays
    SQL NULL; the coordinator failure classification is a separate field.
    """
    if not conn.in_transaction:
        raise PolicyError("ORDINARY_LEAN_V3:RESOURCE_FAILURE_WRITER_TRANSACTION")
    prepared = _active_terminal_preparation(root, row)
    if prepared is not None:
        if not prepared.evidence_current or prepared.resource_safety is None:
            return False
        observation = prepared.resource_safety
    else:
        observation = _owned_lean_resource_observation(root, row, supervisor_rc, conn=conn)
    if not observation["resource_terminal"]:
        return False
    api, protocol = owned_runtime(root)
    need = api._ordinary_lean_need
    current = conn.execute("SELECT * FROM builds WHERE build_id=?", (row["build_id"],)).fetchone()
    original_row = dict(row)
    need(current is not None and dict(current) == original_row and current["state"] == "RUNNING"
         and type(current["tokens"]) is int and current["tokens"] == 1
         and current["exit_code"] is None, "V3_RESOURCE_FAILURE_ORIGINAL_ROW_CAS")
    previous = [event for event in conn.execute("SELECT payload FROM events WHERE build_id=? AND event_type='PROGRESS'",
        (row["build_id"],)) if _main_killed_json_object(event["payload"]).get("kind") in {_OWNED_RESOURCE_PREP, _OWNED_RESOURCE_DONE}]
    need(not previous, "V3_RESOURCE_FAILURE_ALREADY_PREPARED")
    # No deletion/rename in this phase. A rollback leaves both accounting and
    # the actual canonical acquired inode exactly as they were.
    lean_lock._verify_retirement_file(lean_resource_lock_path(root), observation["original_lock"])
    settled = now_iso()
    actual_leaf = observation["child_returncode"]
    changed = conn.execute("UPDATE builds SET state='FAILED',tokens=0,finished_at=?,exit_code=? "
        "WHERE build_id=? AND state='RUNNING' AND tokens=1 AND exit_code IS NULL AND pid=? AND task_id=? AND run_id=?",
        (settled, actual_leaf, row["build_id"], row["pid"], row["task_id"], row["run_id"])).rowcount
    need(changed == 1, "V3_RESOURCE_FAILURE_UPDATE_CAS")
    emit_event(conn, "PROGRESS", task_id=row["task_id"], run_id=row["run_id"], build_id=row["build_id"],
        agent="main", root=root, payload={"kind": _OWNED_RESOURCE_PREP,
            "schema": "OWNED_JOB_RESOURCE_FAILURE_SETTLEMENT_V1", "original_row": original_row,
            "observation": observation, "settled_at": settled,
            "failure_reason": str(strict_reason)[:2000], "failed_settlement_code": CLAIM_FAIL,
            "failed_settlement_code_basis": "COORDINATOR_EVIDENCE_FAILURE_NOT_A_CHILD_EXIT",
            "proof_kind": "NONE", "mathematical_pass": False,
            "runtime_qualified": False, "baseline_qualified": False,
            "resource_lock_retired": False})
    return True

def _owned_lean_resource_failure_history(conn, root, row):
    """Accept only the real committed existing-ledger PREP -> DONE chain."""
    api, protocol = owned_runtime(root)
    need, chain = api._ordinary_lean_need, []
    for event in conn.execute("SELECT * FROM events WHERE build_id=? ORDER BY event_id", (row["build_id"],)):
        value = _main_killed_json_object(event["payload"])
        if value.get("kind") not in {_OWNED_RESOURCE_PREP, _OWNED_RESOURCE_DONE}:
            continue
        need(event["event_type"] == "PROGRESS" and event["agent"] == "main"
             and event["task_id"] == row["task_id"] and event["run_id"] == row["run_id"],
             "V3_RESOURCE_FAILURE_ACTUAL_EVENT_AUTHOR")
        if not chain:
            need(set(value) == {"kind", "schema", "original_row", "observation", "settled_at", "failure_reason",
                "failed_settlement_code", "failed_settlement_code_basis", "proof_kind", "mathematical_pass",
                "runtime_qualified", "baseline_qualified", "resource_lock_retired"}
                and value["kind"] == _OWNED_RESOURCE_PREP
                and value["schema"] == "OWNED_JOB_RESOURCE_FAILURE_SETTLEMENT_V1"
                and value["resource_lock_retired"] is False and value["failed_settlement_code"] == CLAIM_FAIL
                and value["failed_settlement_code_basis"] == "COORDINATOR_EVIDENCE_FAILURE_NOT_A_CHILD_EXIT",
                "V3_RESOURCE_FAILURE_PREPARATION_EVENT")
            original = value["original_row"]
            need(type(original) is dict and original["state"] == "RUNNING" and original["tokens"] == 1
                 and original["exit_code"] is None and original["build_id"] == row["build_id"],
                 "V3_RESOURCE_FAILURE_ORIGINAL_PREPARED_ROW")
            protocol.instant(value["settled_at"])
        else:
            first = chain[0][1]
            need(len(chain) == 1 and set(value) == {"kind", "schema", "preparation_event", "preparation_sha256",
                "terminal_reference", "controller_reference", "original_lock", "retired_path", "settled_at",
                "previously_retired", "resource_lock_retired", "outcome", "proof_kind", "mathematical_pass",
                "runtime_qualified", "baseline_qualified"}
                and value["kind"] == _OWNED_RESOURCE_DONE
                and value["schema"] == "OWNED_JOB_RESOURCE_FAILURE_SETTLEMENT_V1"
                and value["preparation_event"] == chain[0][0]
                and value["preparation_sha256"] == protocol.digest(first)
                and value["settled_at"] == first["settled_at"]
                and all(value[k] == first["observation"][k] for k in
                        ("terminal_reference", "controller_reference", "original_lock"))
                and value["retired_path"] == _owned_lean_paths(root, row["build_id"])["retired_lock"].relative_to(root).as_posix()
                and type(value["previously_retired"]) is bool and value["resource_lock_retired"] is True
                and value["outcome"] == "FAILED_RESOURCE_ONLY_NO_MATHEMATICAL_PASS",
                "V3_RESOURCE_FAILURE_COMPLETION_EVENT")
        need(value["proof_kind"] == "NONE" and value["mathematical_pass"] is False
             and value["runtime_qualified"] is False and value["baseline_qualified"] is False,
             "V3_RESOURCE_FAILURE_NEVER_PROOF")
        chain.append((event["event_id"], value))
    if chain:
        prepared = chain[0][1]
        expected = dict(prepared["original_row"], state="FAILED", tokens=0,
            exit_code=prepared["observation"]["child_returncode"], finished_at=prepared["settled_at"])
        need(dict(row) == expected, "V3_RESOURCE_FAILURE_PREPARED_ROW_CHANGED")
        observed = _owned_lean_resource_observation(root, row, conn=conn)
        need(observed["resource_terminal"] is True and observed == prepared["observation"],
             "V3_RESOURCE_FAILURE_ORIGINAL_EVIDENCE_CHANGED")
    return chain

def _owned_lean_retire_resource_failure_lock(root, row, receipt):
    """New B1/B2 producer using the existing exact-handle Win32 primitives.

    The older public retirement API is B2-only. This fixed, per-build path
    never overwrites an inode and does not reinterpret that older API.
    """
    api, _protocol = owned_runtime(root)
    need = api._ordinary_lean_need
    bid = str(row["build_id"])
    need(re.fullmatch(r"B-\d{8}T\d{6}Z-[0-9a-f]{8}", bid) is not None
         and row["class"] in {"B1", "B2"}
         and receipt["schema"] == lean_lock.SCHEMA and receipt["evidence_kind"] == "ACQUIRED_HANDLE"
         and receipt["holder"] == "BUILD:" + bid + ":" + row["class"],
         "V3_RESOURCE_RETIREMENT_ORIGINAL_ACQUISITION")
    canonical = lean_resource_lock_path(root)
    retired = _owned_lean_paths(root, bid)["retired_lock"]
    lean_lock._check_parents(retired)
    # Check this permanently preserved original inode FIRST. A subsequent
    # legitimate canonical lock is unrelated and must never be examined here.
    if os.path.lexists(retired):
        lean_lock._verify_retirement_file(retired, receipt)
        return retired, True
    data, expected = lean_lock._validate_receipt(receipt)
    lean_lock._check_parents(canonical)
    fd = lean_lock._pin(canonical)
    try:
        need(lean_lock._identity(fd) == expected and os.fstat(fd).st_nlink == 1
             and lean_lock._read(fd, len(data)) == data and lean_lock._identity(fd) == expected,
             "V3_RESOURCE_RETIREMENT_ORIGINAL_INODE_CHANGED")
        lean_lock._rename_exact_handle(fd, retired)  # ReplaceIfExists remains FALSE.
    finally:
        os.close(fd)
    lean_lock._verify_retirement_file(retired, receipt)
    return retired, False

def complete_resource_failure(root: Path, db: Path, build_id: str):
    """Replay-safe short completion; no process opens, waits, starts or kills."""
    root = Path(root).resolve()
    result = None
    with lean_lock.native_slot_transition(lean_resource_lock_path(root)):
        conn = connect(db, root)
        try:
            begin_immediate(conn)
            row = conn.execute("SELECT * FROM builds WHERE build_id=?", (build_id,)).fetchone()
            if row is not None:
                chain = _owned_lean_resource_failure_history(conn, root, row)
                if chain:
                    first = chain[0][1]
                    receipt = first["observation"]["original_lock"]
                    # Both normal completion and DONE replay authenticate the
                    # original retired inode; neither releases another token.
                    if len(chain) == 1:
                        retired, already = _owned_lean_retire_resource_failure_lock(root, row, receipt)
                        _api, protocol = owned_runtime(root)
                        event_id = emit_event(conn, "PROGRESS", task_id=row["task_id"], run_id=row["run_id"],
                            build_id=build_id, agent="main", root=root, payload={
                                "kind": _OWNED_RESOURCE_DONE, "schema": "OWNED_JOB_RESOURCE_FAILURE_SETTLEMENT_V1",
                                "preparation_event": chain[0][0], "preparation_sha256": protocol.digest(first),
                                **{k: first["observation"][k] for k in
                                   ("terminal_reference", "controller_reference", "original_lock")},
                                "retired_path": retired.relative_to(root).as_posix(),
                                "settled_at": first["settled_at"], "previously_retired": already,
                                "resource_lock_retired": True, "outcome": "FAILED_RESOURCE_ONLY_NO_MATHEMATICAL_PASS",
                                "proof_kind": "NONE", "mathematical_pass": False,
                                "runtime_qualified": False, "baseline_qualified": False})
                        result = {"build_id": build_id, "phase": "COMPLETED", "event_id": event_id,
                                  "previously_retired": already, "proof_kind": "NONE"}
                    else:
                        retired = _owned_lean_paths(root, build_id)["retired_lock"]
                        lean_lock._verify_retirement_file(retired, receipt)
                        result = {"build_id": build_id, "phase": "ALREADY_COMPLETED", "event_id": chain[-1][0],
                                  "previously_retired": True, "proof_kind": "NONE"}
            conn.execute("COMMIT")
        except BaseException:
            rollback(conn)
            raise
        finally:
            conn.close()
    if result is not None:
        resources.forget_acquisition(root, receipt)
    return result

def resume_resource_failures(root, db):
    """Finish only committed PREP records; never use a current PID as evidence."""
    conn = connect_read_only(db)
    try:
        pending, completed = set(), set()
        for event in conn.execute("SELECT build_id,payload FROM events WHERE event_type='PROGRESS' AND agent='main' "
                                  "AND (payload LIKE ? OR payload LIKE ?)",
                                  ("%" + _OWNED_RESOURCE_PREP + "%", "%" + _OWNED_RESOURCE_DONE + "%")):
            kind = _main_killed_json_object(event["payload"]).get("kind")
            if kind == _OWNED_RESOURCE_PREP:
                pending.add(event["build_id"])
            elif kind == _OWNED_RESOURCE_DONE:
                completed.add(event["build_id"])
    finally:
        conn.close()
    results = []
    for bid in sorted(pending - completed):
        results.append(complete_resource_failure(root, db, bid))
    return results

def historical_observation(root: Path, row, supervisor_rc: int) -> dict:
    """Read an actual recorded interval; never qualify a new execution/reuse."""
    return _owned_lean_terminal_observation(root, row, supervisor_rc, _recorded_interval=True)

def _owned_lean_recorded_interval(root, row, evidence):
    """Consume the fully joined native chain without current consumer-code SHA.

    This is private in-process evidence, not a caller-supplied success flag.
    The caller separately joins the latest real Main PASS before consuming it.
    Only fixed B1 negative observations are currently supported; no B2 output,
    parent certificate, mathematical L2/L3 or asset L4 can be minted here.
    """
    api, _protocol = owned_runtime(root)
    need = api._ordinary_lean_need
    metadata, controller = evidence["metadata"], evidence["controller"]
    subject, header_data = metadata["subject"], evidence["header_data"]
    need(row["state"] == "DONE" and type(row["exit_code"]) is int and row["exit_code"] == 0
         and row["class"] == "B1" and row["build_kind"] == "LEAN_FILE"
         and type(header_data) is dict
         and header_data.get("schema") == data_contracts.NEGATIVE_TASK_SCHEMA,
         "HISTORICAL_FIXED_NEGATIVE_ONLY")
    need(not controller["errors"] and metadata["child_returncode"] == 0
         and not evidence["resource_observation"]["reason"], "HISTORICAL_SUCCESSFUL_NATIVE_ONLY")
    refs = subject["inputs_before"]
    by_path = {ref["path"]: ref for ref in refs}
    math_paths = {"lean-toolchain", "lake-manifest.json", "lakefile.toml", row["validated_target"]}
    need(math_paths <= set(by_path) and by_path[row["validated_target"]]["sha256"]
         == row["source_fingerprint"], "HISTORICAL_MATHEMATICAL_INPUT_SET")
    for path in sorted(math_paths):
        need(api._ordinary_lean_read(root, root / path)[1] == by_path[path],
             "HISTORICAL_MATHEMATICAL_INPUT_CHANGED:" + path)
    # A new qualifier may reinterpret bytes only under the original fixed query,
    # statement, reader/setup and source. It may not silently re-pin any of them.
    for field in data_contracts.NEGATIVE_REFERENCE_FIELDS:
        input_manifest.read_bound(root, header_data[field])
    key = data_contracts.record_keys(header_data)["observation"]
    data = metadata[key]
    need(data == controller[key] and data["binding"] == header_data
         and data["source"] == by_path[row["validated_target"]]
         and data["current"] is True and data["native_input_interval_qualified"] is False
         and data["mathematical_acceptance"] is False
         and data["asset_settlement_allowed"] is False, "HISTORICAL_RECORDED_DATA_JOIN")
    reader = data["reader_tcb_observation"]
    need(reader["current"] is True and reader["native_input_interval_qualified"] is False
         and reader["mathematical_acceptance"] is False
         and reader["recipe"] == data_contracts.field(subject, header_data, "recipe"),
         "HISTORICAL_RECORDED_READER_JOIN")
    marker = data_contracts.field(subject, header_data, "workspace")
    need(input_manifest.read_bound(root, marker, limit=4096) == input_manifest.canonical(
        data_contracts.workspace_marker(header_data, reader["recipe"])), "HISTORICAL_WORKSPACE_BINDING")
    for ref in evidence["checked"]:
        need(api._ordinary_lean_read(root, root / ref["path"])[1] == ref,
             "HISTORICAL_EVIDENCE_CHANGED_BEFORE_RETURN")
    # Deliberately false: this observation is unusable as current build-cache
    # authority. Interval truth comes from unchanged native evidence + Main row.
    return {"terminal": True, "child_pid": metadata["child_pid"], "child_returncode": 0,
        "reason": "", "metadata_path": evidence["metadata_ref"]["path"],
        "original_wait": evidence["wait_ref"], "controller": evidence["controller_ref"],
        "main_job_closure": evidence["closure_ref"], "main_ack": evidence["ack_ref"],
        "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
        "resource_quiescence_qualified": True, "resource_observation": evidence["resource_observation"],
        "inputs_current": False, "historical_native_interval_verified": True,
        "evidence_scope": "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL",
        "mathematical_sources_current": True, "controller_wait_observed": True,
        "canonical_runner_returncode": 0, "supervisor_returncode_basis": "ORIGINAL_CONTROLLER_POPEN_WAIT",
        "verified_metadata": evidence["metadata_ref"], "verified_stdout": metadata["stdout"],
        key: {**data, "native_input_interval_qualified": True,
              "reader_tcb_observation": {**reader, "native_input_interval_qualified": True}}}

def _certification_currentness(root, job, subject, evidence, prepared):
    """Qualify the explicit publication and exact frozen dependency inputs once."""
    need = _terminal_need
    module_observation = dependency_observation = None
    resolver_current = False
    metadata = evidence['metadata']
    controller = evidence['controller']
    certification = evidence['certification']
    inputs = evidence['inputs']
    module = evidence['module']
    actual = evidence['actual']
    checked = evidence['checked']
    wait_ref = evidence['wait_ref']
    controller_wait_ref = evidence['controller_wait_ref']
    closure_ref = evidence['closure_ref']
    ack_ref = evidence['ack_ref']
    try:
        resolver_current = _owned_lean_command_profile(root, job, certification) == subject["command_profile"]
    except Exception:
        resolver_current = False
    if module:
        try:
            module_observation = explicit_leaf.validate_recorded(root, job, subject["module_before"],
                metadata["module_artifacts"], metadata["subject_sha256"], wait_ref, actual,
                authority={"main_ack": ack_ref, "main_closure": closure_ref,
                           "controller_wait": controller_wait_ref})
            if actual == 0:
                need(module_observation["publication"] == controller["leaf_publication"],
                     "V3_MAIN_PUBLICATION_REFERENCE")
                checked.append(module_observation["publication"])
        except Exception as exc:
            module_observation = {"current": False, "reason": "EXPLICIT_OUTPUT_UNQUALIFIED:" +
                                  type(exc).__name__ + ":" + str(exc)[:500]}
    try:
        if prepared is None:
            selected = input_manifest.plan(root, build_kind=job["build_kind"], target=job["validated_target"],
                manifest_reference=certification["manifest"], basis_reference=certification["basis"],
                setup_reference=certification["setup"],
                authority=_owned_lean_basis_authority(root, job, certification))
            summary = input_manifest.verify_files(selected)
        else:
            need(prepared.guard_current and prepared.guarded_inputs == inputs
                 and prepared.selection["manifest"] == certification["manifest"],
                 "V3_RETAINED_TERMINAL_INPUTS_REQUIRED")
            summary = {key: prepared.selection[key] for key in
                       ("manifest", "basis", "toolchain", "closure_sha256", "file_count", "bytes")}
        dependency_observation = {"schema": "LEAN_LEAF_DEPENDENCY_OBSERVATION_V1",
            "authority": "MAIN_REDERIVED_COMPLETE_FROZEN_IMPORT_AND_ARTIFACT_CLOSURE",
            "current": True, **summary}
    except Exception:
        resolver_current = False
    return module_observation, dependency_observation, resolver_current


def _owned_lean_terminal_observation(root: Path, row, supervisor_rc: int, *, _recorded_interval=False) -> dict:
    """New native basis only; independently join actual Main, runner and ledger."""
    unknown = {"terminal": False, "child_pid": None, "child_returncode": None,
               "reason": "ORDINARY_LEAN_V3_TERMINAL_UNKNOWN"}
    try:
        root = Path(root).resolve()
        api, protocol = owned_runtime(root)
        need = api._ordinary_lean_need
        prepared = _active_terminal_preparation(root, row)
        evidence = native_evidence.read_original_interval(root, row, supervisor_rc)
        job = evidence['job']
        paths = evidence['paths']
        metadata = evidence['metadata']
        controller = evidence['controller']
        header_data = evidence['header_data']
        certification = evidence['certification']
        input_profile = evidence['input_profile']
        subject = evidence['subject']
        inputs = evidence['inputs']
        command = evidence['command']
        module = evidence['module']
        pid = evidence['pid']
        actual = evidence['actual']
        resource_observation = evidence['resource_observation']
        checked = evidence['checked']
        metadata_ref = evidence['metadata_ref']
        wait_ref = evidence['wait_ref']
        controller_ref = evidence['controller_ref']
        controller_wait_ref = evidence['controller_wait_ref']
        closure_ref = evidence['closure_ref']
        ack_ref = evidence['ack_ref']
        if _recorded_interval:
            need(prepared is None, "HISTORICAL_READER_CANNOT_CONSUME_LIVE_TERMINAL_CAPABILITY")
            return _owned_lean_recorded_interval(root, row, evidence)
        reason = resource_observation["reason"]
        module_observation = None
        resolver_current = False
        dependency_observation = None
        header_observation = None
        if certification is not None:
            module_observation, dependency_observation, resolver_current = (
                _certification_currentness(root, job, subject, evidence, prepared))
        elif header_data is not None:
            try:
                data_api = _owned_lean_data_api(header_data)
                recipe = data_contracts.field(subject, header_data, "recipe")
                if prepared is None:
                    selected = data_api.plan(root, binding_value=header_data,
                        build_kind=job["build_kind"], target=job["validated_target"],
                        source_fingerprint=job["source_fingerprint"])
                    summary = data_api.verify_files(root, selected, recipe=recipe)
                else:
                    need(prepared.guard_current and prepared.guarded_inputs == inputs
                         and prepared.header_data == header_data, "V3_RETAINED_TERMINAL_INPUTS_REQUIRED")
                    need(type(prepared.retained_inputs) is _OwnedLeanRetainedInputs,
                         "V3_RETAINED_TERMINAL_READER_REQUIRED")
                    summary = prepared.retained_inputs.reader_observation(
                        root, job, inputs, header_data, prepared.selection, recipe)
                need(summary == data_contracts.field(metadata, header_data, "observation")
                     == data_contracts.field(controller, header_data, "observation"),
                     "V3_HEADER_DATA_AND_READER_INTERVAL_OBSERVATIONS")
                marker = data_contracts.field(subject, header_data, "workspace")
                need(input_manifest.read_bound(root, marker, limit=4096) == input_manifest.canonical(
                    data_contracts.workspace_marker(header_data, data_contracts.field(subject, header_data, "recipe"))),
                    "V3_HEADER_WORKSPACE_RECIPE_BINDING")
                header_observation = summary
                resolver_current = True
            except Exception:
                resolver_current = False
        elif module:
            leaf = module_leaf
            module_observation = leaf.validate_recorded(root, job, subject["module_before"],
                metadata["module_artifacts"], metadata["subject_sha256"], wait_ref, actual,
                require_output=actual == 0 and not reason,
                observation_origin="RUNNER_BEFORE_ORIGINAL_CREATEPROCESS")
            try:
                resolver_current = command == leaf.actual_command(root, job["command"])
            except Exception:
                resolver_current = False
        else:
            executable = api.shutil.which("lake", path=os.environ.get("PATH"))
            resolver_current = bool(executable and os.path.normcase(str(Path(executable).resolve()))
                                    == os.path.normcase(str(Path(command[0]).resolve())))
        need(supervisor_rc == (actual if actual != 0 else 2 if reason else 0), "V3_SUPERVISOR_VS_CHILD_RESULT")
        for binding in checked:
            need(api._ordinary_lean_read(root, root / binding["path"])[1] == binding,
                 "V3_EVIDENCE_CHANGED_BEFORE_RETURN")
        current_inputs = []
        inputs_current = resolver_current
        for binding in inputs:
            try:
                current = (binding if prepared is not None and prepared.guard_current
                           and prepared.guarded_inputs == inputs else
                           api._ordinary_lean_read(root, root / binding["path"])[1])
                current_inputs.append({"path": binding["path"], "binding": current, "error": None})
                inputs_current = inputs_current and current == binding
            except Exception as exc:
                current_inputs.append({"path": binding["path"], "binding": None, "error": type(exc).__name__})
                inputs_current = False
        if module_observation is not None:
            inputs_current = inputs_current and module_observation["current"]
        result = {"terminal": not controller["errors"], "child_pid": pid, "child_returncode": actual,
            "reason": "" if not controller["errors"] else "ORDINARY_LEAN_V3_MAIN_EVIDENCE_ERROR",
            "metadata_path": metadata_ref["path"], "original_wait": wait_ref, "controller": controller_ref,
            "native_identity_scope": "ORIGINAL_CREATEPROCESS_HANDLE_AND_RETAINED_NAMED_JOB",
            "resource_quiescence_qualified": True, "resource_observation": resource_observation,
            "inputs_current": inputs_current, "current_input_observations": current_inputs,
            "controller_wait_observed": True, "canonical_runner_returncode": supervisor_rc,
            "supervisor_returncode_basis": "ORIGINAL_CONTROLLER_POPEN_WAIT",
            "main_job_closure": closure_ref, "main_ack": ack_ref}
        if module:
            result["module_artifact_observation"] = module_observation
        if dependency_observation is not None:
            result["dependency_manifest"] = dependency_observation
        if data_contracts.input_profile_allows({"schema": data_contracts.METADATA_TASK_SCHEMA}, input_profile) and inputs_current and not controller["errors"] and actual == 0 and not reason:
            result["verified_metadata"] = metadata_ref
            result["verified_stdout"] = metadata["stdout"]
        if header_observation is not None and inputs_current and not controller["errors"] and actual == 0 and not reason:
            result["verified_metadata"] = metadata_ref
            result["verified_stdout"] = metadata["stdout"]
            result[data_contracts.record_keys(header_data)["observation"]] = {**header_observation, "native_input_interval_qualified": True,
                "reader_tcb_observation": {**header_observation["reader_tcb_observation"],
                                           "native_input_interval_qualified": True}}
        return result
    except Exception as exc:
        unknown["reason"] += ":" + type(exc).__name__ + ":" + str(exc)[:1000]
        return unknown

def terminal_observation(root: Path, row, supervisor_rc: int) -> dict:
    """Version-select historical V2 or exact owned V3/V4 wire; never downgrade."""
    try:
        api = ordinary_runtime(Path(root).resolve())
        paths = _ordinary_lean_paths(root, str(row["build_id"]))
        raw, _binding = api._ordinary_lean_read(root, paths["metadata"], 262144)
        schema = api._ordinary_lean_json(raw.decode("utf-8")).get("schema")
        conn = connect_read_only(Path(root).resolve() / ".coord/state.sqlite")
        try:
            grant = conn.execute("SELECT payload FROM events WHERE event_type='BUILD_GRANTED' AND build_id=? "
                "ORDER BY event_id DESC LIMIT 1", (str(row["build_id"]),)).fetchone()
            original = _main_killed_json_object(grant["payload"]) if grant is not None else {}
        finally:
            conn.close()
        prospective = original.get("ordinary_execution_protocol") == "OWNED_JOB_PRODUCTION_PROTOCOL_V1"
        if schema in native_records.OWNED_LEAN_METADATA_SCHEMAS:
            if not prospective or original.get("ordinary_runner_mode") != "BUILD_RUNNER_ORDINARY_LEAN_V3":
                raise PolicyError("ORDINARY_LEAN_V3:ORIGINAL_V3_GRANT_REQUIRED")
            return _owned_lean_terminal_observation(root, row, supervisor_rc)
        if schema == "BUILD_RUNNER_ORDINARY_LEAN_LOG_V2":
            if prospective or "ordinary_execution_protocol" in original:
                raise PolicyError("ORDINARY_LEAN_V3:GRANTED_PROTOCOL_DOWNGRADE_REFUSED")
            # A V3 Main context never accepts a V2 replacement sidecar.
            context_raw, _ = api._ordinary_lean_read(root, paths["context"], 262144)
            if api._ordinary_lean_json(context_raw.decode("utf-8")).get("schema") != "ORDINARY_LEAN_CONTROLLER_CONTEXT_V2":
                raise PolicyError("ORDINARY_LEAN_V3:V2_DOWNGRADE_REFUSED")
            return _ordinary_lean_terminal_observation_v2(root, row, supervisor_rc)
    except Exception:
        pass
    return {"terminal": False, "child_pid": None, "child_returncode": None,
            "reason": "ORDINARY_LEAN_VERSIONED_TERMINAL_UNKNOWN"}

def _ordinary_lean_terminal_observation_v2(root: Path, row, supervisor_rc: int) -> dict:
    """Main current qualification composed with the independent original V2 reader."""
    unknown = {"terminal": False, "child_pid": None, "child_returncode": None,
               "reason": "ORDINARY_LEAN_V2_TERMINAL_UNKNOWN"}
    try:
        root = root.resolve()
        api = ordinary_runtime(root)
        need = api._ordinary_lean_need
        evidence = legacy_evidence.read_original_interval(root, row, supervisor_rc)
        job = evidence['job']
        subject = evidence['subject']
        metadata = evidence['metadata']
        metadata_ref = evidence['metadata_ref']
        inputs = evidence['inputs']
        is_direct = evidence['is_direct']
        is_module = evidence['is_module']
        pid = evidence['pid']
        actual = evidence['actual']
        wait_ref = evidence['wait_ref']
        controller = evidence['controller']
        controller_ref = evidence['controller_ref']
        resource_observation = evidence['resource_observation']
        resource_reason = evidence['resource_reason']
        checked_refs = evidence['checked_refs']
        canonical_runner_rc = evidence['canonical_runner_rc']
        resolved = api.shutil.which("lake", path=os.environ.get("PATH"))
        recorded_command = subject.get("actual_command")
        need(type(recorded_command) is list and (is_direct or len(recorded_command) == len(job["command"]))
             and all(type(v) is str for v in recorded_command)
             and Path(recorded_command[0]).is_absolute(), "RECORDED_LAKE_COMMAND")
        actual_command = [str(Path(recorded_command[0]).resolve()), *job["command"][1:]]
        named_r126 = False
        if is_direct:
            # Use the recorded source vector to choose the historical reader. A new
            # vector must also match the original grant checked at the controller.
            named_r126 = any(isinstance(ref,dict) and ref.get("path")==
                "tools/coordinator/paid_batch_binding_r126.py" for ref in subject["inputs_before"])
            modern_self0 = any(isinstance(ref, dict) and ref.get("path") ==
                "tools/coordinator/p02_four_parent_runner_r12121.py" for ref in subject["inputs_before"])
            need(modern_self0 == _self0_command(job["command"]) and not (modern_self0 and named_r126),
                 "EXACT_SELF0_BROKER_INPUTS")
            if modern_self0:
                direct = _self0_api(root)
            elif named_r126:
                binding = api._r126_broker_binding()
                direct = binding.producer()
                need(controller["paid_input_batch"]["owner"].get("broker_sources") == binding.recorded_sources(inputs),
                     "R126_RECORDED_BROKER_INPUTS")
            else:
                direct = legacy_direct
            leaf = direct
            fp = json.loads(row["content_fingerprint"])
            need(direct.fingerprint_bound(fp,root) and direct.fresh.canonical_hash(fp) == row["content_key"], "DIRECT_REQUEST_INPUT")
            actual_command = direct.command(root, job["build_id"], fp["direct_inputs"]["toolchain"],job["validated_target"])
            need(recorded_command == actual_command, "RECORDED_DIRECT_NATIVE_COMMAND")
            try:
                resolver_current = direct.leaf.toolchain(root) == fp["direct_inputs"]["toolchain"]
            except (OSError, ValueError, KeyError, TypeError):
                resolver_current = False
        elif is_module:
            leaf = module_leaf
            try:
                resolver_current = actual_command == leaf.actual_command(root, job["command"])
            except (OSError, ValueError, KeyError, TypeError):
                resolver_current = False
        else:
            resolver_current = (type(resolved) is str and bool(resolved)
                                and os.path.normcase(str(Path(resolved).resolve()))
                                == os.path.normcase(actual_command[0]))
        need(recorded_command == actual_command, "RECORDED_LAKE_COMMAND")
        module_observation = None
        if is_module:
            observe_record = leaf.validate_recorded
            if not is_direct:
                parent = publication_state
                active_publication = getattr(parent, "_publication", None)
                view = active_publication.get() if active_publication is not None else None
                owner = getattr(view, "ordinary_record_owner", None)
                if owner is not None:
                    reader = sys.modules.get("scoped_ordinary_record_inputs_r126")
                    if reader is not None and type(owner) is getattr(reader, "OrdinaryRecords", None):
                        reader_path = root/"work/session/R12-20261119/r126-native-owner-consumer/scoped_ordinary_record_inputs_r126.py"
                        reader_sha = "e8a54d653746495e75e08e2c688b7b8ffcf7bcc1bcf0d2ae36e11c387712aad1"
                    else:
                        reader = sys.modules.get("scoped_ordinary_record_inputs_r122")
                        reader_path = Path(__file__).resolve().with_name("scoped_ordinary_record_inputs_r122.py")
                        reader_sha = runtime_sources.pin("scoped_ordinary_record_inputs_r122.py")
                    need(type(view) is parent.PublicationRead and view.root == root and reader is not None
                         and Path(reader.__file__).resolve() == Path(reader.__spec__.origin).resolve() == reader_path
                         and hashlib.sha256(reader_path.read_bytes()).hexdigest() == reader_sha
                         and reader._THIS_MODULE is reader and type(owner) is reader.OrdinaryRecords
                         and owner.publication is view and reader._ACTIVE.get() is owner,
                         "ORDINARY_PUBLICATION_READER_SOURCE")
                    observe_record = reader.selected(root, observe_record)
            module_observation = observe_record(
                root, job, subject["module_before"], metadata["module_artifacts"],
                metadata["subject_sha256"], wait_ref, actual,
                require_output=actual == 0 and not metadata["errors"] and not resource_reason)
        return legacy_evidence._current_observation(evidence, resolver_current=resolver_current,
                                                    module_observation=module_observation)
    except Exception:
        return unknown

def runner_terminal_observation(root: Path, row: sqlite3.Row, supervisor_rc: int) -> dict[str, Any]:
    """A supervisor exit alone does not prove that its actual child terminated."""
    if str(row["build_kind"] or "") == recovery.RECOVERY_KIND:
        return recovery.recovery_terminal_observation(root, row, supervisor_rc)
    if str(row["build_kind"] or "") == tree.TREE_KIND:
        return tree.tree_terminal_observation(root, row, supervisor_rc)
    if intent.ordinary_monitored(row):
        return terminal_observation(root, row, supervisor_rc)
    unknown = {"terminal": False, "child_pid": None, "child_returncode": None,
               "reason": "RUNNER_CHILD_TERMINATION_UNVERIFIED"}
    try:
        bid = str(row["build_id"])
        if re.fullmatch(r"[A-Za-z0-9._-]+", bid) is None:
            return unknown
        root = root.resolve()
        path = root / ".coord/build_exit" / (bid + ".metadata.json")
        if path.is_symlink() or path.resolve() != path or path.stat().st_size > 65536:
            return unknown
        metadata = _main_killed_json_object(path.read_text(encoding="utf-8"))
        supervisor = row["pid"]
        child = metadata.get("child_pid")
        if (metadata.get("schema") != "BUILD_RUNNER_LOG_V1"
                or metadata.get("state") != "FINISHED"
                or metadata.get("command_origin") != "MAIN_CANONICAL_BUILDER"
                or metadata.get("command") != parse_build_argv(row)
                or type(supervisor) is not int or supervisor <= 0
                or type(metadata.get("runner_pid")) is not int or metadata["runner_pid"] != supervisor
                or type(metadata.get("supervisor_pid")) is not int or metadata["supervisor_pid"] != supervisor
                or type(child) is not int or child <= 0 or child == supervisor
                or metadata.get("returncode_kind") != "ACTUAL_CHILD_EXIT"
                or type(metadata.get("returncode")) is not int or metadata["returncode"] != supervisor_rc
                or type(metadata.get("child_returncode")) is not int or metadata["child_returncode"] != supervisor_rc
                or metadata.get("runner_error") is not None
                or not isinstance(metadata.get("cwd"), str)
                or Path(metadata["cwd"]).resolve() != root):
            return unknown
        values = [metadata.get(key) for key in (
            "child_start_observed_before_utc", "child_start_observed_after_utc",
            "child_exit_observed_after_utc", "finished_at_utc")]
        if any(not isinstance(value, str) or not value for value in values):
            return unknown
        times = [parse_iso(value) for value in values]
        if any(value is None for value in times) or not all(
                left <= right for left, right in zip(times, times[1:])):
            return unknown
        return {"terminal": True, "child_pid": child, "child_returncode": supervisor_rc,
                "reason": "", "metadata_path": path.relative_to(root).as_posix(),
                "time_semantics": "supervisor observations, not OS-exact lifetime"}
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return unknown

def _artifact_validators(row):
    kind = str(row["build_kind"] or "")
    validators = {recovery.RECOVERY_KIND: recovery.validate_recovery_result,
                  tree.TREE_KIND: tree.validate_tree_result, REPLAY_KIND: validate_replay_result}
    if kind == FRESH_KIND and not _direct_leaf_target(kind, row["validated_target"]):
        validators[kind] = validate_fresh_result
    return validators


def _validated_artifact(root, row, prepared, kind):
    """Use the actual prepared validation or the same original result reader."""
    try:
        if prepared is None:
            evidence = _artifact_validators(row)[kind](root, row)
        else:
            evidence, validation_error = prepared.validation[kind]
            if validation_error:
                raise ValueError(validation_error)
        return evidence, ""
    except (OSError, ValueError, TypeError, KeyError) as exc:
        error = type(exc).__name__ + ":" + str(exc)
        prefix = {recovery.RECOVERY_KIND: "GENERATION_RECOVERY_RESULT_REFUSED=",
                  tree.TREE_KIND: "FRESH_TREE_RESULT_REFUSED=",
                  FRESH_KIND: "FRESH_ARTIFACT_RESULT_REFUSED=",
                  REPLAY_KIND: "BASIS_REPLAY_RESULT_REFUSED="}[kind]
        emit_err(prefix + (str(exc) if kind == REPLAY_KIND else error))
        return None, error


def _terminal_result_payload(row, outcome):
    """Project already classified Main terminal facts without IO or authority changes."""
    return {
        "kind": "BUILD_RESULT" if outcome['qualified_observation'] else "BUILD_RESULT_UNQUALIFIED",
        "failure_class": outcome['failure_class'],
        "resource_observation": outcome['observation'].get("resource_observation"),
        "exit_code": outcome['rc'],
        "actual_process_exit_code": (
            outcome['supervisor_rc'] if outcome['replay'] and outcome['execution_observed'] else outcome['observation']["child_returncode"]),
        "actual_process_kind": "ORIGINAL_NATIVE_LEAN_HEAD" if _direct_leaf_target(row["build_kind"],row["validated_target"]) else "VALIDATED_REPLAY_SUPERVISOR" if outcome['replay'] else ("LAST_PHASE_LAKE_CHILD" if (outcome['tree_run'] or outcome['recovery_run']) else "LAKE_CHILD"),
        "supervisor_exit_code": outcome['supervisor_rc'] if outcome['supervisor_exit_observed'] else None,
        "supervisor_exit_observed": outcome['supervisor_exit_observed'],
        "process_started": outcome['process_started'],
        "execution_observed": outcome['execution_observed'],
        "child_pid": outcome['observation']["child_pid"],
        "child_termination_reason": outcome['observation']["reason"],
        "resource_lock_receipt_present": outcome['receipt'] is not None,
        "resource_lock_released": outcome['lock_released'],
        "class": outcome['cls'],
        "content_key": outcome['use_key'], "content_fingerprint": outcome['use_fp'],
        "admission_content_key": outcome['admit_key'],
        "recomputed_content_key": outcome['ckey'],
        "recomputed_content_fingerprint": outcome['fp'],
        "fingerprint_error": outcome['fingerprint_error'],
        "stale_input": outcome['stale_input'],
        "trigger_type": str(row["trigger_type"] or ""),
        "checkpoint_ref": str(row["checkpoint_ref"] or ""),
        "tree_health": outcome['tree_health'] if outcome['cls'] == "B3" else (
            "TREE_GREEN" if outcome['rc'] == 0 and outcome['qualified_observation'] else
            "TREE_RED" if outcome['rc'] != 0 and outcome['qualified_observation'] else "TREE_UNCHANGED"),
        "effective_input_qualification": "PARTIAL_NOT_BASELINE_ACCEPTANCE",
        "drain": True,
        **({"canonical_runner_returncode": outcome['observation'].get("canonical_runner_returncode"),
            "supervisor_returncode_basis": outcome['observation'].get("supervisor_returncode_basis", "UNOBSERVED"),
            "ordinary_lean_original_wait": outcome['observation'].get("original_wait"),
            "ordinary_lean_controller": outcome['observation'].get("controller"),
            "strict_inputs_current": outcome['observation'].get("inputs_current", False),
            "native_identity_scope": outcome['observation'].get("native_identity_scope", "ORIGINAL_POPEN_HEAD_ONLY"),
            "resource_quiescence_qualified": outcome['observation'].get("resource_quiescence_qualified", False),
            "resource_scope": (("WORKLOAD_ONLY_ORIGINAL_NAMED_JOB_HANDLES"
                                if outcome['observation'].get("main_job_closure") else
                                "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS")
                               if outcome['observation'].get("resource_observation") else None)} if outcome['strict_lean'] else {}),
        **({"owned_job_main_ack": outcome['observation']["main_ack"],
            "owned_job_main_closure": outcome['observation']["main_job_closure"]}
           if outcome['observation'].get("main_job_closure") is not None else {}),
        **({"scoped_native_publication": outcome['publication']} if outcome['publication'] is not None else {}),
        **({"ordinary_module_artifact_observation": outcome['observation']["module_artifact_observation"]}
           if outcome['observation'].get("module_artifact_observation") is not None else {}),
        **({"dependency_manifest": outcome['observation']["dependency_manifest"]}
           if outcome['observation'].get("dependency_manifest") is not None else {}),
        **({key: outcome['observation'][key] for key in ("header_data_observation", "metadata_data_observation", "negative_data_observation", "ancestor_data_observation")
            if outcome['observation'].get(key) is not None}),
        **({"verified_metadata": outcome['observation']["verified_metadata"], "verified_stdout": outcome['observation']["verified_stdout"]}
           if outcome['observation'].get("verified_metadata") is not None else {}),
        **({"basis_environment_evidence": outcome['environment_evidence']} if outcome['environment_evidence'] else {}),
        **({"generation_recovery_evidence": outcome['recovery_evidence'],
            "origin_generation_build_id": recovery.ORIGIN_BUILD_ID,
            "actual_phase_outcomes": outcome['observation'].get("actual_phases", []),
            "artifact_validation_error": outcome['recovery_error'],
            "artifact_validation_exit_code": (0 if outcome['recovery_evidence'] else CLAIM_FAIL) if outcome['recovery_validation_attempted'] else None,
            "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE"} if outcome['recovery_run'] else {}),
        **({"fresh_local_tree_evidence": outcome['tree_evidence'],
            "actual_phase_outcomes": outcome['observation'].get("actual_phases", []),
            "artifact_validation_error": outcome['tree_error'],
            "artifact_validation_exit_code": (0 if outcome['tree_evidence'] else CLAIM_FAIL) if outcome['tree_validation_attempted'] else None,
            "runtime_qualified": False, "baseline_qualified": False} if outcome['tree_run'] else {}),
        **({"fresh_artifact_evidence": outcome['fresh_evidence'],
            "artifact_validation_error": outcome['fresh_error'],
            "artifact_validation_exit_code": (0 if outcome['fresh_evidence'] else CLAIM_FAIL) if outcome['fresh_validation_attempted'] else None,
            "runtime_qualified": False, "baseline_qualified": False} if outcome['fresh'] else {}),
    }


def _prepared_settlement(conn, root, row, rc, ckey, fp, fingerprint_error,
                         execution_observed, process_started):
    """Authenticate the retained terminal and live owner before any result mutation."""
    strict_lean = intent.ordinary_monitored(row)
    prepared = _active_terminal_preparation(root, row)
    if strict_lean and process_started and prepared is None:
        emit_err("MAIN_TERMINAL_PREPARATION_REQUIRED=" + str(row["build_id"]))
        return  # No expensive reader is allowed to run under this writer lock.
    if prepared is not None:
        reason = prepared.compare(conn, row)
        if (prepared.rc != rc or prepared.process_started != process_started
                or prepared.execution_observed != execution_observed
                or prepared.fingerprint[:2] != (ckey, fp)):
            reason = "TERMINAL_PREPARATION_ARGUMENT_MISMATCH"
        if reason:
            if (strict_lean and process_started and reason in {
                    "TERMINAL_CURRENT_OWNER_OR_ATTEMPT_CHANGED", "TERMINAL_CURRENT_OWNER_NOT_LIVE",
                    "TERMINAL_CURRENT_LEASE_EXPIRED"}):
                _owned_lean_prepare_resource_failure(conn, root, row,
                    rc if execution_observed else None, reason)
            emit_err(reason + "=" + str(row["build_id"]))
            return
        fingerprint_error = fingerprint_error or prepared.fingerprint[2] or prepared.guard_error
    strict_observation = None
    if strict_lean and process_started:
        strict_observation = prepared.observation
        if not prepared.evidence_current:
            emit_err("ORDINARY_LEAN_TERMINAL_EVIDENCE_UNRETAINED=" + str(row["build_id"]))
            return
        if prepared.guard_error:
            if _owned_lean_prepare_resource_failure(conn, root, row,
                    rc if execution_observed else None, "TERMINAL_INPUT_GUARD:" + prepared.guard_error):
                return
            emit_err("ORDINARY_LEAN_TERMINAL_UNKNOWN=" + str(row["build_id"]))
            return
        if not execution_observed or not strict_observation["terminal"]:
            if _owned_lean_prepare_resource_failure(conn, root, row,
                    rc if execution_observed else None, strict_observation["reason"]):
                return  # Caller COMMITs PREP; retirement is a later transaction.
            emit_event(conn, "PROGRESS", task_id=row["task_id"] or "", run_id=row["run_id"] or "",
                build_id=row["build_id"], root=root,
                payload={"kind": "ORDINARY_LEAN_V2_TERMINAL_UNKNOWN",
                         "canonical_runner_returncode": rc if execution_observed else None,
                         "actual_child_exit_code": strict_observation["child_returncode"],
                         "reason": strict_observation["reason"],
                         "accounting_unchanged": True, "resource_lock_retained": True})
            return
    return strict_lean, prepared, strict_observation, fingerprint_error


def finalize_executed_build(
    conn: sqlite3.Connection,
    root: Path,
    row: sqlite3.Row,
    rc: int,
    ckey: str,
    fp: str,
    *,
    fingerprint_error: str = "",
    execution_observed: bool = True,
    process_started: bool = True,
) -> None:
    """Preserve observed outcome while refusing unbound PASS or unsafe release."""
    prepared_result = _prepared_settlement(conn, root, row, rc, ckey, fp,
        fingerprint_error, execution_observed, process_started)
    if prepared_result is None:
        return
    strict_lean, prepared, strict_observation, fingerprint_error = prepared_result
    cls = str(row["class"] or "").upper()
    argv = parse_build_argv(row)
    admit_key = str(row["content_key"] or "")
    admit_fp = str(row["content_fingerprint"] or "")
    use_key, use_fp = admit_key, admit_fp
    stale_input = bool(
        fingerprint_error or not admit_key or not ckey
        or not fingerprint_is_bound(admit_fp,root)
        or not fingerprint_is_bound(fp,root)
        or admit_key != ckey or admit_fp != fp)
    supervisor_rc = rc
    supervisor_exit_observed = execution_observed
    environment_evidence = None
    fresh_evidence = None
    fresh_error = ""
    fresh = str(row["build_kind"] or "") == FRESH_KIND and not _direct_leaf_target(row["build_kind"], row["validated_target"])
    tree_run = str(row["build_kind"] or "") == tree.TREE_KIND
    tree_evidence, tree_error = None, ""
    recovery_run = str(row["build_kind"] or "") == recovery.RECOVERY_KIND
    recovery_evidence, recovery_error = None, ""
    recovery_validation_attempted = recovery_run and rc == 0 and supervisor_exit_observed
    if recovery_validation_attempted:
        recovery_evidence, recovery_error = _validated_artifact(root, row, prepared, recovery.RECOVERY_KIND)
        if recovery_error:
            rc = CLAIM_FAIL
    tree_validation_attempted = tree_run and rc == 0 and supervisor_exit_observed
    if tree_validation_attempted:
        tree_evidence, tree_error = _validated_artifact(root, row, prepared, tree.TREE_KIND)
        if tree_error:
            rc = CLAIM_FAIL
    fresh_validation_attempted = fresh and rc == 0 and supervisor_exit_observed
    if fresh_validation_attempted:
        fresh_evidence, fresh_error = _validated_artifact(root, row, prepared, FRESH_KIND)
        if fresh_error:
            rc = CLAIM_FAIL
    replay = str(row["build_kind"] or "") == REPLAY_KIND
    if replay and rc == 0 and supervisor_exit_observed:
        environment_evidence, replay_error = _validated_artifact(root, row, prepared, REPLAY_KIND)
        if replay_error:
            rc = CLAIM_FAIL
    observation = (
        {"terminal": bool(environment_evidence), "child_pid": None,
         "child_returncode": None,
         "reason": "" if environment_evidence else "BASIS_REPLAY_TERMINATION_UNVERIFIED"}
        if replay else (strict_observation if strict_observation is not None
                        else prepared.observation if prepared is not None
                        else runner_terminal_observation(root, row, supervisor_rc))
    )
    if strict_lean:
        stale_input = stale_input or not observation.get("inputs_current", False)
        supervisor_exit_observed = bool(observation.get("controller_wait_observed", False))
    execution_observed = bool(observation["terminal"] and (strict_lean or supervisor_exit_observed))
    receipt = _original_build_lock_receipt(conn, row)
    publication = None
    if _direct_leaf_target(row["build_kind"],row["validated_target"]) and rc == 0:
        try:
            if stale_input or receipt is None or not execution_observed:
                raise ValueError("DIRECT_LEAF:UNQUALIFIED_BROKER_SETTLEMENT")
            producer = _self0_api(root) if _self0_command(parse_build_argv(row)) else direct_leaf_provider()
            publication = producer.publish(root,row,observation,receipt)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            fresh_error = "DIRECT_LEAF_PUBLICATION:" + str(exc)
            emit_err(fresh_error)
            rc = CLAIM_FAIL
    safe_release = not process_started or execution_observed
    lock_released = bool(receipt is not None and safe_release
                         and resources.release_lean_resource_lock(root, receipt))
    qualified_observation = bool(execution_observed and not stale_input
                                 and receipt is not None and lock_released)
    if not lock_released:
        emit_err("LEAN_RESOURCE_LOCK_RETAINED=" + str(row["build_id"]))
        if strict_lean and prepared is not None:
            return  # Changed/unreleasable original lock leaves accounting and token held.
    conn.execute(
        "UPDATE builds SET state=?, tokens=0, finished_at=?, exit_code=? WHERE build_id=?",
        ("DONE" if rc == 0 else "FAILED", now_iso(), rc, row["build_id"]),
    )
    tree_health = "TREE_UNCHANGED"
    if cls == "B3":
        if tree_run or recovery_run:
            # Finite local outputs cannot pay the external baseline/ordinary green gate.
            tree_health = "TREE_UNCHANGED"
        elif not qualified_observation:
            tree_health = "UNQUALIFIED_OBSERVATION"
        else:
            tree_health = "TREE_GREEN" if rc == 0 else "TREE_RED"
            meta_set(conn, TREE_HEALTH_META, tree_health)
        refresh_full_waiting(conn)
    failure_class = None
    if rc != 0:
        try:
            resource_detail = observation.get("resource_observation") or {}
            failure_class = resources.failure_from_files(
                build_exit_path(root / ".coord/state.sqlite", str(row["build_id"])),
                rc, resource_detail.get("reason"),
                broker_error=bool(fresh_error or tree_error or recovery_error))
        except (OSError, ValueError, TypeError):
            failure_class = bnc.FAIL_BROKER_TOOL if bnc is not None else "BROKER_TOOL"
    if bnc is not None and rc != 0 and use_key and qualified_observation:
        try:
            bnc.record_failure(
                conn, content_key=use_key, target_key=str(row["target_key"] or ""),
                fail_class=failure_class or bnc.FAIL_BROKER_TOOL,
                argv=argv,
                fingerprint_json={"raw": use_fp}, failed_at=now_iso(), exit_code=rc,
            )
        except Exception:
            pass
    event_kind = ("BUILD_PASS" if rc == 0 else "BUILD_FAIL") if qualified_observation else "PROGRESS"
    emit_event(
        conn, event_kind,
        task_id=row["task_id"] or "", run_id=row["run_id"] or "",
        build_id=row["build_id"], agent="main",
        payload=_terminal_result_payload(row, {
            'admit_key': admit_key, 'ckey': ckey, 'cls': cls,
            'environment_evidence': environment_evidence, 'execution_observed': execution_observed, 'failure_class': failure_class,
            'fingerprint_error': fingerprint_error, 'fp': fp, 'fresh': fresh,
            'fresh_error': fresh_error, 'fresh_evidence': fresh_evidence, 'fresh_validation_attempted': fresh_validation_attempted,
            'lock_released': lock_released, 'observation': observation, 'process_started': process_started,
            'publication': publication, 'qualified_observation': qualified_observation, 'rc': rc,
            'receipt': receipt, 'recovery_error': recovery_error, 'recovery_evidence': recovery_evidence,
            'recovery_run': recovery_run, 'recovery_validation_attempted': recovery_validation_attempted, 'replay': replay,
            'stale_input': stale_input, 'strict_lean': strict_lean, 'supervisor_exit_observed': supervisor_exit_observed,
            'supervisor_rc': supervisor_rc, 'tree_error': tree_error, 'tree_evidence': tree_evidence,
            'tree_health': tree_health, 'tree_run': tree_run, 'tree_validation_attempted': tree_validation_attempted,
            'use_fp': use_fp, 'use_key': use_key
        }),
        root=root,
    )
