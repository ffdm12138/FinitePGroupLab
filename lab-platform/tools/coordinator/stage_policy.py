"""REQ-FPG-034 admission from actual ARCH7 engineering authority.

Stage B is P02-exclusive. No P02/full-domain producer or Stage C authority is
invented; source-sensitive mathematics remains gated at actual consumption.
"""
from __future__ import annotations
import performance_acceptance_r122 as performance_verifier
from build_task_scope import (
    PERF_PLAN,
    _value,
    _writes,
    PROBE_TASK,
    PROBE_FILE,
    PROBE_ROUTE,
    import_probe_task,
    import_probe_card,
    NATIVE_ENGINEERING_TASK,
    NATIVE_ENGINEERING_FILE,
    NATIVE_ENGINEERING_CASE,
    NATIVE_ENGINEERING_SOURCE,
    NATIVE_ENGINEERING_SOURCE_SHA,
    NATIVE_ENGINEERING_ROUTE,
    native_engineering_task,
    native_engineering_target,
    native_engineering_card,
    native_engineering_build_scope,
    SCIENCE_TASK,
    SCIENCE_LEAF,
    science_build_scope,
)

from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import owned_job_fault_contract as faults
import hashlib
import json
import re
import sqlite3
from typing import Any

from arch7_history import validated_stage_authority
from task_admission_identity import canonical_admission_transaction_id, committed_admission_card, task_contract
import build_input_manifest as certification_inputs
import certification_task_contract as certification

CONTRACT = "docs/history/exec-plans/2026-11-15-strict-three-stage-execution-order.md"
CURRENT_PLAN = "docs/exec-plans/active/2026-12-01-r15-science-first.md"
CURRENT_REQUIREMENT = "REQ-FPG-067"
REQUIREMENTS = "docs/requirements/USER_REQUIREMENTS.md"
STAGE_A = "STAGE_A_PROJECT_CLEANUP"
STAGE_B = "STAGE_B_P02_EXCLUSIVE"
STAGE_C = "STAGE_C_OPEN_FRONTIERS"
GATE_A = "ARCH7_FINAL_ACCEPTED"
GATE_B = "P02_FULLY_CERTIFIED"
PERF_UNPAID = "REQ_FPG_041_PERF_UNPAID"
LEGACY_PERF = {
    "TASK-FRONTIER-20261119-R12-P02-ORIGINAL-PAID-ARTIFACT-CHANGE-JOURNAL-REUSE",
    "TASK-FRONTIER-20261119-R12-P02-ORIGINAL-L4-SAME-SNAPSHOT-CONTEXT-REUSE",
}
from maintenance_journal import R126_RESOURCE_TASK
R126_RESOURCE_CARD_SHA = "f10cfce2bbdeecd6e532f2159a0b7bc158de7dc67f1d157e9d9e8cbf3ad0c616"
UNIMPLEMENTED = "STAGE_ACCEPTANCE_PRODUCER_UNIMPLEMENTED"
R14_PLAN = "docs/exec-plans/active/2026-11-27-r14-architecture-refactor-and-p02.md"
R14_ENTRY = "CURRENT_CANONICAL_ENTRY.md"
R14_REQUIREMENT = "REQ-FPG-064"
R14_MAINTENANCE_TASK = re.compile(
    r"TASK-FRONTIER-(?P<date>[0-9]{8})-R122-P02-R140-MAINTENANCE-(?P<slice>[A-Z0-9]+(?:-[A-Z0-9]+)*)")
R14_HOT_UPDATE_DOCS = frozenset({
    "AGENTS.md", "tools/AGENTS.md", "GOALS.md", "PLANS.md",
    "THUNDER_GOAL_6PRO_REUSABLE.md", "CURRENT_CANONICAL_ENTRY.md",
    "docs/requirements/USER_REQUIREMENTS.md", "harness/continuation.md",
})
R14_MAINTENANCE_DOCS = frozenset({
    R14_PLAN,
    "harness/resume/CURRENT.md",
    "harness/build-log.md",
    "docs/design-docs/execution-model.md",
    "docs/architecture/COORDINATOR_MODULARITY_REPORT.json",
    "docs/research/P_SERIES_MASTER_REGISTER_20261125.md",
})
R14_MAINTENANCE_ENGINEERING_INPUTS = frozenset({
    "tools/coordinator/bounded_parent_delta.lean",
    "tools/coordinator/history/science_native_registration_r131.source",
})

R14_MAINTENANCE_PYTHON_LAUNCHERS = frozenset({
    "tools/campaign/supervisor.py",
    "tools/coordinator/agent_bridge.cmd",
    "tools/coordinator/agent_bridge.ps1",
})


import literature as _static_literature
import store as _static_store

class StagePolicyError(ValueError):
    pass


@dataclass(frozen=True)
class StageSnapshot:
    stage: str
    basis: str
    acceptance_producer_implemented: bool = False
    performance_gate: str = ""


def require_contract(root: Path) -> None:
    for rel in (CONTRACT, REQUIREMENTS):
        path = Path(root) / rel
        try:
            if not path.is_file():
                raise StagePolicyError("MISSING_CURRENT_STAGE_CONTRACT_OR_REQUIREMENTS")
            if "REQ-FPG-034" not in path.read_text(encoding="utf-8"):
                raise StagePolicyError("STRICT_STAGE_CONTRACT_NOT_BOUND")
        except (OSError, UnicodeError) as exc:
            raise StagePolicyError("STAGE_CONTRACT_READ_FAILED") from exc


def _performance_verifier():
    expected = Path(__file__).resolve().with_name("performance_acceptance_r122.py")
    spec = getattr(performance_verifier, "__spec__", None)
    if (not expected.is_file() or spec is None or not spec.origin
            or Path(spec.origin).resolve() != expected
            or Path(performance_verifier.__file__).resolve() != expected):
        return None
    return performance_verifier


def _verified_performance_candidate(conn: sqlite3.Connection, root: Path) -> dict | None:
    """The acceptance producer verifies the current version and every PERF-0..4 obligation."""
    verifier = _performance_verifier()
    return verifier.validated_performance_authority(root, conn) if verifier else None


@dataclass
class _AdvisoryPlan:
    root: Path
    connection: sqlite3.Connection
    stage: StageSnapshot | None = None
    open: bool = True


_ADVISORY_PLAN = ContextVar("strict_stage_read_only_plan", default=None)


@contextmanager
def read_only_plan(root: Path, conn: sqlite3.Connection):
    """Bind authority only to the private, query-only SQLite reader of this plan."""
    if conn.execute("PRAGMA query_only").fetchone()[0] != 1:
        raise StagePolicyError("PLAN_REQUIRES_QUERY_ONLY_CONNECTION")
    root = Path(root).resolve()
    owned = not conn.in_transaction
    if owned:
        conn.execute("BEGIN")
    plan = _AdvisoryPlan(root, conn)
    try:
        try:
            verifier = _performance_verifier()
            reporter = getattr(verifier, "read_only_report", None)
        except (OSError, ImportError, AttributeError, ValueError):
            reporter = None
        report = reporter(root, conn) if callable(reporter) else nullcontext()
        with report:
            token = _ADVISORY_PLAN.set(plan)
            try:
                yield
            finally:
                plan.open = False
                _ADVISORY_PLAN.reset(token)
    finally:
        if owned and conn.in_transaction:
            conn.rollback()


def _performance_gate(conn: sqlite3.Connection, root: Path) -> str:
    try:
        candidate = _verified_performance_candidate(conn, root)
        if not isinstance(candidate, dict) or type(candidate.get("event_id")) is not int:
            return PERF_UNPAID
        digest = candidate.get("evidence_sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return PERF_UNPAID
        row = conn.execute("SELECT event_type,payload FROM events WHERE event_id=?",
                           (candidate["event_id"],)).fetchone()
        if row and row[0] == "PERF_ACCEPTED" and json.loads(row[1]).get("evidence_sha256") == digest:
            return "PERF_ACCEPTED"
    except (OSError, ImportError, AttributeError, TypeError, ValueError, KeyError, sqlite3.Error):
        pass  # Unknown/corrupt authority keeps engineering available and mathematics gated.
    return PERF_UNPAID


def current_stage(conn: sqlite3.Connection, root: Path) -> StageSnapshot:
    """Consume only the complete official ARCH7 authority, never bare gate flags.

    ARCH7 is durable engineering history. Current mathematical consumption still
    requires its own source/artifact-sensitive certificate validator. The full
    original-domain P02 producer is not implemented here, so C stays closed.
    """
    plan = _ADVISORY_PLAN.get()
    scoped = (plan is not None and plan.open and plan.connection is conn and conn.in_transaction
              and plan.root == Path(root).resolve() and conn.execute("PRAGMA query_only").fetchone()[0] == 1)
    if scoped and plan.stage is not None:
        return plan.stage
    require_contract(root)
    try:
        accepted = validated_stage_authority(Path(root).resolve(), conn)
    except (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error, ImportError) as exc:
        raise StagePolicyError('ARCH7_AUTHORITY_INVALID:' + str(exc)) from exc
    if accepted is not None:
        state = StageSnapshot(STAGE_B, 'ARCH7_FINAL_ACCEPTED:EVENT:' + str(accepted['event_id']), True, _performance_gate(conn, root))
    else:
        state = StageSnapshot(STAGE_A, 'ARCH7_GATE_UNSATISFIED_OR_NOT_VERIFIED', True)
    if scoped:
        plan.stage = state
    return state





def task_allowed(stage: str, row: Any) -> bool:
    """Pure stage selection, not an acceptance or claimability decision."""
    tid = _value(row, "task_id")
    lane = _value(row, "lane").lower()
    if not tid or not lane:
        return False
    if stage == STAGE_A:
        cls = _value(row, "task_class").upper()
        architecture_class = cls in {"ARCHITECTURE", "AUDIT", "CLEANUP", "VALIDATION"} or cls.startswith("ARCHITECTURE_")
        return lane == "architecture" and tid.startswith("TASK-ARCHITECTURE-") and architecture_class
    if stage == STAGE_B:
        return "-P02-" in tid and lane not in {"architecture", "cleanup"}
    if stage == STAGE_C:
        return True
    return False




# Engineering observation of a historical importer only. New task rows never inherit
# the native scope of their siblings or of the producing mathematical task.
PROBE_TEMPLATE_SHA = "98bec8ea4553dce491d659ed86536e028ab6c9256d4cf2e04f19e764cfc069fc"
PROBE_WORDS = re.compile(
    rb'private def observedBuild : String := "(B-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8})"\n'
    rb'private def observedSource : String := "(FinitePGroups/FrontierR4/[A-Za-z][A-Za-z0-9_]*[.]lean)"\n'
)






def _probe_source(root, row):
    path = root / _value(row, "target")
    if path.resolve() != path or path.stat().st_size > 8192:
        raise StagePolicyError("PROBE_WITNESS_PATH_OR_SIZE")
    with path.open("rb") as stream:
        source = stream.read(8193)
    if len(source) > 8192:
        raise StagePolicyError("PROBE_WITNESS_PATH_OR_SIZE")
    digest = hashlib.sha256(source).hexdigest()
    if _value(row, "route_key") != PROBE_ROUTE + digest:
        raise StagePolicyError("PROBE_SIGNED_CONTENT_MISMATCH")
    params = PROBE_WORDS.search(source)
    if params is None:
        raise StagePolicyError("PROBE_WITNESS_STRUCTURE")
    normalized = (source[:params.start(1)] + b"@BUILD@" + source[params.end(1):params.start(2)]
                  + b"@SOURCE@" + source[params.end(2):])
    if hashlib.sha256(normalized).hexdigest() != PROBE_TEMPLATE_SHA:
        raise StagePolicyError("PROBE_UNREVIEWED_PROGRAM")
    return digest, params[1].decode("ascii"), params[2].decode("ascii")


def _probe_original(conn, bid, target):
    row = conn.execute("SELECT state,exit_code,build_kind,validated_target,task_id,run_id "
                       "FROM builds WHERE build_id=?", (bid,)).fetchone()
    events = conn.execute("SELECT task_id,run_id,payload FROM events WHERE build_id=? "
                          "AND event_type='BUILD_PASS' LIMIT 2", (bid,)).fetchall()
    if (row is None or tuple(row)[:4] != ("DONE", 0, "LEAN_FRESH_ARTIFACT", target)
            or len(events) != 1 or tuple(events[0])[:2] != tuple(row)[4:]):
        raise StagePolicyError("PROBE_ORIGINAL_BUILD_MISMATCH")
    evidence = json.loads(events[0][2])
    observation = evidence["ordinary_module_artifact_observation"]
    if not (evidence["actual_process_kind"] == "ORIGINAL_NATIVE_LEAN_HEAD"
            and evidence["actual_process_exit_code"] == 0 and evidence["resource_lock_released"] is True
            and evidence["strict_inputs_current"] is True and observation["current"] is True
            and observation["origin_observation"] == "NEW_NATIVE_LEAF_OUTPUT"):
        raise StagePolicyError("PROBE_ORIGINAL_PUBLICATION_MISMATCH")
    return observation["before"]


def _probe_ref(reference, path, limit):
    if not (isinstance(reference, dict) and set(reference) == {"path","bytes","sha256"}
            and reference["path"] == path and type(reference["bytes"]) is int
            and 0 < reference["bytes"] <= limit and isinstance(reference["sha256"], str)
            and re.fullmatch("[0-9a-f]{64}", reference["sha256"])):
        raise StagePolicyError("PROBE_ORIGINAL_INPUT_SCOPE")
    return reference


def probe_inputs(root, row, conn):
    """Bind a reviewed witness to an existing bounded original Main-granted native build."""
    if not import_probe_card(row):
        raise StagePolicyError("PROBE_TASK_SHAPE")
    digest, bid, source = _probe_source(root, row)
    prefix = ".coord/build_exit/" + bid + ".module."
    before = _probe_ref(_probe_original(conn, bid, source), prefix+"before.json", 128 << 10)
    path = root / before["path"]
    if path.resolve() != path or path.stat().st_size != before["bytes"]:
        raise StagePolicyError("PROBE_ORIGINAL_BEFORE_PATH_OR_SIZE")
    with path.open("rb") as stream:
        raw = stream.read((128 << 10) + 1)
    if hashlib.sha256(raw).hexdigest() != before["sha256"]:
        raise StagePolicyError("PROBE_ORIGINAL_BEFORE_CHANGED")
    original = json.loads(raw)
    shape = original["artifact_map"]
    if not (type(shape["files"]) is int and 0 < shape["files"] <= 20000
            and type(shape["bytes"]) is int and 0 < shape["bytes"] <= 4 << 30):
        raise StagePolicyError("PROBE_ORIGINAL_MAP_BUDGET")
    refs = [_probe_ref(original["source"], source, 64 << 10),
            _probe_ref(original["setup_snapshot"], prefix+"setup.json", 1 << 20)]
    for reference in refs:
        path = root/reference["path"]
        if path.resolve() != path or path.stat().st_size != reference["bytes"]:
            raise StagePolicyError("PROBE_ORIGINAL_INPUT_CHANGED")
        with path.open("rb") as stream:
            raw = stream.read(reference["bytes"] + 1)
        if len(raw) != reference["bytes"] or hashlib.sha256(raw).hexdigest() != reference["sha256"]:
            raise StagePolicyError("PROBE_ORIGINAL_INPUT_CHANGED")
    return [{"path":_value(row, "target"), "sha256":digest,
             "bytes":(root/_value(row, "target")).stat().st_size}, before, *refs]


def _probe_current(root, row):
    from contextlib import closing
    try:
        db = (root / ".coord/state.sqlite").resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(db, uri=True)) as conn:
            probe_inputs(root.resolve(), row, conn)
        return True
    except (sqlite3.Error, StagePolicyError, KeyError, IndexError, OSError, ValueError, TypeError):
        return False


# This is an engineering cancellation acceptance slice, never a SCIENCE leaf.
# Its only native target is a fixed inert program. Main must select the exact
# pre-ACK revocation case before granting it; that case is never allowed GO.










def native_engineering_source(root, row):
    """Read bounded exact bytes; no imports, user program, alias, or hard link."""
    if not native_engineering_card(row):
        raise StagePolicyError("NATIVE_ENGINEERING_CARD_SHAPE")
    root = Path(root).resolve()
    path = root / _value(row, "target")
    if path.resolve() != path or not path.is_file():
        raise StagePolicyError("NATIVE_ENGINEERING_SOURCE_PATH")
    expected = faults.source_for_target(_value(row, "target"), NATIVE_ENGINEERING_SOURCE)
    before = path.stat()
    if before.st_nlink != 1 or before.st_size != len(expected):
        raise StagePolicyError("NATIVE_ENGINEERING_SOURCE_SIZE_OR_LINK")
    with path.open("rb") as stream:
        raw = stream.read(len(expected) + 1)
    after = path.stat()
    if (raw != expected
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
        raise StagePolicyError("NATIVE_ENGINEERING_SOURCE_CHANGED")
    return {"path": _value(row, "target"), "bytes": len(raw), "sha256": hashlib.sha256(expected).hexdigest()}


def _native_engineering_current(root, row):
    try:
        native_engineering_source(root, row)
        # Main verifies its actual broker/policy composition before any command side effect.
        if "jsonl_raw" in row.keys():
            rec_to_row = _static_store.rec_to_row
            card = json.loads(row["jsonl_raw"])
            mutable = {"state", "blocker", "claimed_at", "heartbeat", "owner_run_id", "jsonl_raw"}
            if not all(row[k] == v for k, v in rec_to_row(card).items() if k not in mutable):
                return False
        return True
    except (OSError, ValueError, AttributeError, TypeError, KeyError, IndexError, ImportError):
        return False


def _r14_maintenance_file(path: str) -> bool:
    """File-edit scope only; this grants no command or generated-output authority."""
    return (path in R14_MAINTENANCE_DOCS or path in R14_HOT_UPDATE_DOCS
            or path in R14_MAINTENANCE_PYTHON_LAUNCHERS
            or path in R14_MAINTENANCE_ENGINEERING_INPUTS
            or re.fullmatch(r"tools/coordinator/[A-Za-z0-9_]+[.]py", path) is not None
            or re.fullmatch(r"tools/(?:check_|test_check_|normalize_)[A-Za-z0-9_]+[.]py", path) is not None)


def _r14_maintenance_shape(row: Any) -> bool:
    """Exact R14 engineering proposal, separate from the historical PERF shape."""
    try:
        card = json.loads(row["jsonl_raw"]) if "jsonl_raw" in row.keys() else row
        match = R14_MAINTENANCE_TASK.fullmatch(_value(row, "task_id"))
        requirement_ids = card.get("requirement_ids") if isinstance(card, dict) else None
        if not (isinstance(card, dict) and match
                and isinstance(requirement_ids, list) and requirement_ids
                and all(type(value) is str and re.fullmatch(r"REQ-FPG-[0-9]{3}", value)
                        for value in requirement_ids)
                and len(requirement_ids) == len(set(requirement_ids))
                and R14_REQUIREMENT in requirement_ids
                and _value(row, "lane") == "verification"
                and _value(row, "task_class") == "INTEGRATION"
                and _value(row, "build_class") == "NONE"
                and _value(row, "owner_role") == card.get("owner_role") == "MAIN_INLINE"
                and card.get("authorization_ref") == card.get("value_ref") == R14_PLAN
                and _value(row, "route_key") == "R140_MAINTENANCE:REQ-FPG-064:" + match["slice"]
                and card.get("requires_proof_route") is False
                # Build NONE creates no mathematical L3 authority or gate.
                # This flag does not exempt independent engineering review.
                and card.get("independent_verification") is False
                and card.get("promotion_candidate") == "NO"
                and card.get("source_bindings", []) == []
                and not card.get("semantic_override_reason")):
            return False
        evidence = "work/session/R14-" + match["date"] + "/" + match["slice"].lower() + "/"
        resume = "work/resume/" + _value(row, "task_id") + ".md"
        writes, reads = _writes(row), card.get("read_set")
        if not (isinstance(reads, list) and all(isinstance(p, str) for p in reads)
                and {R14_PLAN, REQUIREMENTS, R14_ENTRY}.issubset(reads)
                and writes and len(writes) == len(set(writes))
                and {evidence, resume}.issubset(writes)
                and _value(row, "expected_artifact") == evidence + "result.json"
                and _value(row, "target") in writes
                and _r14_maintenance_file(_value(row, "target"))
                and all(p in {evidence, resume} or _r14_maintenance_file(p) for p in writes)):
            return False
        if (any(path in R14_HOT_UPDATE_DOCS or path in R14_MAINTENANCE_ENGINEERING_INPUTS
                for path in writes) and "REQ-FPG-066" not in requirement_ids):
            return False
        if "jsonl_raw" in row.keys():
            fields = ("task_id", "lane", "task_class", "build_class", "owner_role",
                      "target", "route_key", "value_ref", "expected_artifact")
            persisted_reads = row["read_set"]
            if isinstance(persisted_reads, str):
                persisted_reads = json.loads(persisted_reads)
            if (any(_value(row, key) != _value(card, key) for key in fields)
                    or writes != card.get("write_set") or persisted_reads != reads
                    or row["requires_proof_route"] not in (False, 0)
                    or row["independent_verification"] not in (False, 0)
                    or _value(row, "promotion_candidate") != "NO"):
                return False
        return True
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        return False


def _current_authority(root: Path) -> bool:
    """Read current user authority independently of immutable R14 card identity."""
    root = Path(root).resolve()
    try:
        for relative in (R14_ENTRY, CURRENT_PLAN, REQUIREMENTS):
            path = root / relative
            if path.resolve() != path or not path.is_file():
                return False
            with path.open("rb") as stream:
                raw = stream.read((4 << 20) + 1)
            if len(raw) > 4 << 20:
                return False
            text = raw.decode("utf-8-sig")
            if CURRENT_REQUIREMENT not in text:
                return False
            if relative != REQUIREMENTS and not (
                    "CURRENT_CANONICAL_ENTRY=R15" in text
                    and "USER_REQUIREMENT=REQ-FPG-067" in text):
                return False
        return True
    except (OSError, UnicodeError):
        return False


def _r14_maintenance_current(root: Path, row: Any) -> bool:
    """Check current routing evidence; only Main's exact commit grants dispatch."""
    return _r14_maintenance_shape(row) and _current_authority(root)


def _r14_certification_current(root: Path, row: Any) -> bool:
    """Current typed proposal and source pins, independent of Main's exact commit.

    Full manifests, original native observations, leases, and mathematical gates
    are still checked by their consuming paths; this only admits the card.
    """
    load_proof_route_registry, rec_to_row = _science_readers()
    try:
        if not _current_authority(root):
            return False
        card = json.loads(row["jsonl_raw"]) if "jsonl_raw" in row.keys() else row
        parsed = certification.parse_task(card)
        if parsed["kind"] == "LEAF":
            registry, errors = load_proof_route_registry(root)
            if errors:
                return False
            certification.proof_route_sources(card, registry)
        for ref in card["source_bindings"]:
            observed = certification_inputs.read_file(Path(root) / ref["path"])[1]
            if observed["sha256"] != ref["sha256"]:
                return False
        if "jsonl_raw" in row.keys():
            mutable = {"state", "blocker", "claimed_at", "heartbeat", "owner_run_id", "jsonl_raw"}
            return all(row[key] == value for key, value in rec_to_row(card).items() if key not in mutable)
        return True
    except (OSError, ValueError, AttributeError, UnicodeError, TypeError, KeyError, IndexError):
        return False


def _maintenance_shape(row: Any) -> bool:
    tid = _value(row, "task_id")
    if _value(row, "lane") != "verification" or _value(row, "task_class") != "INTEGRATION":
        return False
    if R14_MAINTENANCE_TASK.fullmatch(tid):
        return _r14_maintenance_shape(row)
    if native_engineering_task(tid) or native_engineering_target(_value(row, "target")):
        return native_engineering_card(row)
    if import_probe_task(tid):
        return import_probe_card(row)
    if tid in LEGACY_PERF:
        return _value(row, "build_class") == "B1"
    if (not re.fullmatch(r"TASK-FRONTIER-[0-9]{8}-R122-P02-[A-Z0-9]+(?:-[A-Z0-9]+)*", tid)
            or _value(row, "build_class") != "NONE" or _value(row, "value_ref") != PERF_PLAN):
        return False
    # A new maintenance proposal may change precise coordinator files and its
    # own evidence. Main still has to commit the exact card before dispatch.
    artifact = _value(row, "expected_artifact")
    match = re.fullmatch(r"(work/session/[A-Za-z0-9_-]+/([A-Za-z0-9_-]+)/)[A-Za-z0-9_.-]+", artifact)
    if not match or match[2].lower() == "main":
        return False
    allowed = {match[1], "work/resume/" + tid + ".md"}
    writes = _writes(row)
    return bool(writes) and match[1] in writes and all(
        path in allowed or re.fullmatch(r"tools/coordinator/[A-Za-z0-9_]+\.py", path)
        for path in writes
    )


def _r126_signed_card(card: Any) -> bool:
    raw = json.dumps(card, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest() == R126_RESOURCE_CARD_SHA


def _r126_live_card(row: Any) -> bool:
    # The original proposal carries typed arrays and booleans. Compare the
    # persisted contract with the exact same projection the coordinator uses.
    rec_to_row = _static_store.rec_to_row
    try:
        raw = json.loads(row["jsonl_raw"])
        raw.pop("state", None)
        raw.pop("heartbeat", None)
        raw.update(blocker="", owner_run_id="", claimed_at="")
        if not _r126_signed_card(raw):
            return False
        booked = {"state","heartbeat","blocker","owner_run_id","claimed_at","jsonl_raw"}
        return all(row[k] == v for k,v in rec_to_row(raw).items() if k not in booked)
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return False


SCIENCE_PLAN = "docs/exec-plans/active/2026-11-23-r128-architecture-reduction-p02-first.md"
SCIENCE_PLAN_SOURCE = "docs/history/exec-plans/2026-11-23-r128-architecture-reduction-p02-first.md"




def _science_readers():
    # Existing two deferred edges remain explicit until their read-only closure
    # is split from the high-level lifecycle modules; both card versions share it.
    load_proof_route_registry = _static_literature.load_proof_route_registry
    rec_to_row = _static_store.rec_to_row
    return load_proof_route_registry, rec_to_row


def _science_shape(root, row, match):
    """Bind original source identity, archived provenance and current authority."""
    if not _current_authority(root):
        return False
    load_proof_route_registry, rec_to_row = _science_readers()
    try:
        card = json.loads(row["jsonl_raw"]) if "jsonl_raw" in row.keys() else row
        tid = _value(card, "task_id")
        slug = match[2].lower()
        directory = "work/session/R12-20261119/r128-" + slug + "/"
        target = _value(card, "target")
        if not (_value(card, "lane") == "proof" and _value(card, "task_class") in {"PROOF", "PROOF_RECONSTRUCTION"}
                and card.get("requires_proof_route") is True and not card.get("semantic_override_reason")
                and card.get("promotion_candidate", "NO") == "NO" and bool(target)
                and _value(card, "value_ref") == SCIENCE_PLAN and (root / SCIENCE_PLAN_SOURCE).is_file()
                and _value(card, "expected_artifact") == directory + "result.json"):
            return False
        allowed = {directory, "work/resume/" + tid + ".md"}
        if match[1] == "LEAN-LEAF":
            if _value(card, "build_class") not in {"B1", "B2"} or not SCIENCE_LEAF.fullmatch(target):
                return False
            allowed.update({target, target[:-5] + ".proof.md"})
        elif _value(card, "build_class") != "NONE":
            return False
        writes = _writes(card)
        reads = card.get("read_set")
        routes = card.get("literature_route_ids", card.get("proof_route_ids"))
        if (len(writes) != len(allowed) or set(writes) != allowed or not isinstance(reads, list)
                or SCIENCE_PLAN not in reads or not isinstance(routes, list) or not routes
                or not all(isinstance(rid, str) and "-P02-" in rid for rid in routes)):
            return False
        registry, errors = load_proof_route_registry(root)
        if errors:
            return False
        for rid in routes:
            route = registry[rid]
            sources = route.get("source_artifacts")
            if (not sources or card["task_class"] not in route["applicable_task_classes"]
                    or "FINITE_P_GROUPS" not in route["supported_domains"]):
                return False
            for ref in sources:
                path = (root / ref["path"]).resolve()
                if (ref["path"] not in reads or not path.is_relative_to(root.resolve())
                        or not re.fullmatch("[0-9a-f]{64}", ref["sha256"])):
                    return False
                with path.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if digest != ref["sha256"]:
                    return False
        if "jsonl_raw" in row.keys():
            mutable = {"state", "blocker", "claimed_at", "heartbeat", "owner_run_id", "jsonl_raw"}
            return all(row[key] == value for key, value in rec_to_row(card).items() if key not in mutable)
        return True
    except (OSError, ValueError, AttributeError, UnicodeError, TypeError, KeyError, IndexError):
        return False


def _committed_maintenance(root: Path, row: Any, *, exact_card: bool = False) -> bool:
    tid = _value(row, "task_id")
    # Only derive these two exact project-local paths after the id shape check.
    try:
        txid = canonical_admission_transaction_id(tid)
    except ValueError:
        return False
    receipt_path = "work/receipts/" + txid + ".receipt.json"
    try:
        tx = json.loads((root / "work/transactions" / (txid + ".json")).read_text(encoding="utf-8"))
        receipt = json.loads((root / receipt_path).read_text(encoding="utf-8"))
        card = committed_admission_card(tid, tx, receipt)
        if card is None or (tid == R126_RESOURCE_TASK and not _r126_signed_card(card)):
            return False
        if exact_card:
            raw = json.loads(row["jsonl_raw"])
            return task_contract(raw) == task_contract(card) and raw.get("owner_role") == card.get("owner_role")
        fields = ("lane", "task_class", "build_class", "target", "route_key",
                  "expected_artifact", "value_ref", "deliverable")
        return all(_value(row, field) == _value(card, field) for field in fields) and _writes(row) == _writes(card)
    except (OSError, TypeError, ValueError, IndexError, KeyError, UnicodeError):
        return False


def dispatch_allowed(state: StageSnapshot, root: Path, row: Any, *, proposing: bool = False) -> bool:
    if not task_allowed(state.stage, row):
        return False
    if R14_MAINTENANCE_TASK.fullmatch(_value(row, "task_id")):
        return (state.stage == STAGE_B and _r14_maintenance_current(Path(root), row)
                and (proposing or _committed_maintenance(Path(root), row, exact_card=True)))
    if certification.is_task_id(_value(row, "task_id")):
        return (state.stage == STAGE_B and _r14_certification_current(Path(root), row)
                and (proposing or _committed_maintenance(Path(root), row, exact_card=True)))
    if native_engineering_task(_value(row, "task_id")) or native_engineering_target(_value(row, "target")):
        return (state.stage == STAGE_B and _native_engineering_current(Path(root), row)
                and (proposing or _committed_maintenance(Path(root), row, exact_card=True)))
    science = SCIENCE_TASK.fullmatch(_value(row, "task_id"))
    if science:
        return (state.stage == STAGE_B and _science_shape(Path(root), row, science)
                and (proposing or _committed_maintenance(Path(root), row, exact_card=True)))
    if _value(row, "task_id") == R126_RESOURCE_TASK:
        if state.stage != STAGE_B or state.performance_gate != PERF_UNPAID:
            return False
        if proposing:
            return isinstance(row, dict) and _r126_signed_card(row)
        return _r126_live_card(row) and _committed_maintenance(root, row)
    if import_probe_task(_value(row, "task_id")):
        return (_probe_current(Path(root).resolve(), row)
                and (proposing or _committed_maintenance(Path(root), row)))
    if state.performance_gate != PERF_UNPAID:
        return True
    # The active PERF subgate comes from machine policy even if the plan is
    # moved. There is no producer of verified full PERF evidence yet. An
    # event name, user-editable flag or successful build cannot unlock math.
    if not _maintenance_shape(row):
        return False
    if proposing:
        return _value(row, "task_id") not in LEGACY_PERF
    return _committed_maintenance(root, row)


def preflight_error(conn: sqlite3.Connection, root: Path, row: Any, *,
                    proposing: bool | None = None) -> str:
    try:
        state = current_stage(conn, root)
    except StagePolicyError as exc:
        return str(exc)
    if not task_allowed(state.stage, row):
        return state.stage + ":TASK_OUTSIDE_ACTIVE_STAGE:" + _value(row, "task_id")
    if (state.performance_gate == PERF_UNPAID or _value(row, "task_id") == R126_RESOURCE_TASK
            or SCIENCE_TASK.fullmatch(_value(row, "task_id"))
            or certification.is_task_id(_value(row, "task_id"))
            or native_engineering_task(_value(row, "task_id"))
            or native_engineering_target(_value(row, "target"))):
        tid = _value(row, "task_id")
        exists = conn.execute("SELECT 1 FROM tasks WHERE task_id=?", (tid,)).fetchone()
        is_proposal = exists is None if proposing is None else proposing
        if not dispatch_allowed(state, root, row, proposing=is_proposal):
            if certification.is_task_id(tid):
                return "R14_CERTIFICATION_AUTHORITY_OR_INPUTS_INVALID:" + tid
            if native_engineering_task(tid) or native_engineering_target(_value(row, "target")):
                return "R133_NATIVE_ENGINEERING_AUTHORITY_INVALID:" + tid
            if SCIENCE_TASK.fullmatch(tid):
                return "R128_P02_RESEARCH_AUTHORITY_OR_ROUTE_INVALID:" + tid
            return PERF_UNPAID + ":MAINTENANCE_AUTHORITY_REQUIRED:" + tid
    return ""


def dispatch_task_ids(conn: sqlite3.Connection, root: Path) -> frozenset[str]:
    """Use the current strict stage rather than a superseded LIT program pool.

    Every returned candidate still needs normal Main claim_preflight; no leases,
    task states, build prerequisites, capacity or value checks are bypassed.
    """
    state = current_stage(conn, root)
    try:
        rows = conn.execute("SELECT * FROM tasks WHERE state='READY'")
        return frozenset(_value(row, "task_id") for row in rows
                         if dispatch_allowed(state, root, row))
    except sqlite3.Error as exc:
        raise StagePolicyError("STAGE_TASK_READ_FAILED") from exc
