"""Read-only transaction admission and mathematical evidence validation.

This owner returns exact validation errors and the bound handoff digest.
The journal owner alone applies operations, opens writer transactions, restores
backups, and emits commit receipts. No operation is resolved through callbacks.
"""
from __future__ import annotations

import asset_semantics_v2 as asset_semantics
import frontier_authority
import stage_policy
import p02_formal_gate_r1212 as p02_formal
from program import (
    validate_program_replacement,
    ProgramError,
    preflight_program_task,
    digest,
    program_snapshot_read,
)
from literature import _validate_literature_record, validate_proof_route_append
from basis_evidence import validate_portfolio
import basis_portfolio
from handoff_validate import validate_handoff_record
import certification_task_contract as certification_contracts
import math_review_intake
from task_admission_identity import (
    TASK_LEDGER,
    canonical_admission_transaction_id,
    maintenance_admission_identity,
    maintenance_admission_errors,
    task_contract,
)
from core import (
    Any,
    Path,
    Sequence,
    TRANSACTION_ALLOWED_OPS,
    TRANSACTION_OPERATION_KEYS,
    TRANSACTION_OPERATION_PATHS,
    file_sha256,
    is_human_check_path,
    is_production_lease_path,
    json,
    looks_like_dir,
    norm_path,
    root_relative_path,
    root_unknown_paths,
    sqlite3,
)
from store import read_jsonl_records
from task_state import architecture_ready_count

def _validated_expected_writes(root, record, errors):
    expected_raw = record.get("expected_writes")
    expected = expected_raw if isinstance(expected_raw, list) else []
    if not isinstance(expected_raw, list):
        errors.append("expected_writes_not_list")
    normalized_expected: list[str] = []
    for raw in expected:
        try:
            rel = root_relative_path(root, str(raw))
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not rel:
            errors.append("empty_expected_write")
            continue
        if rel.split("/", 1)[0] in {".git", ".lake"}:
            errors.append(f"protected_expected_write:{rel}")
        if rel.startswith("work/") or rel.startswith("docs/") or rel.startswith("campaign/"):
            normalized_expected.append(rel)
        else:
            errors.append(f"expected_write_outside_whitelist:{rel}")
    return normalized_expected


def _base_acceptance_errors(root, operation, payload, index, record, observed,
                            acceptance_inputs, prepare_l4, current_validation):
    errors = []
    if prepare_l4:
        # This opt-in path only publishes PREPARED. Read and bind the exact
        # V2 evidence envelope; the math verdict is produced during validation.
        try:
            envelope = asset_semantics.bound_json(root, payload.get("acceptance"))
            if (payload.get("schema") != asset_semantics.ACCEPTANCE_SCHEMA or payload.get("profile") != asset_semantics.PROFILE
                    or envelope.get("asset_id") != payload.get("asset_id")
                    or envelope.get("profile") != asset_semantics.PROFILE):
                raise ValueError("L4_PREPARE_ENVELOPE_SUBJECT_MISMATCH")
        except (OSError, KeyError, TypeError, ValueError) as exc:
            errors.append("base_acceptance:" + str(exc))
        return errors
    if current_validation is not None:
        # Only the exact result freshly published by this still-open
        # validate-apply operation may replace the outside-writer duplicate.
        stamp = current_validation.get(str(index))
        if stamp is not None and stamp.get("operation_sha256") == digest(operation):
            observed[str(index)] = stamp
            return errors
    if acceptance_inputs is not None or "l4_checked_inputs" in record:
        stamps = record.get("l4_checked_inputs")
        expected = stamps.get(str(index)) if isinstance(stamps, dict) else None
        reasons, binding = _checked_acceptance_operation(root, operation, payload, expected=expected)
        if binding is not None:
            observed[str(index)] = binding
    else:
        reasons = basis_portfolio.validate_acceptance_proposal(root, payload)
    errors.extend(f"base_acceptance:{reason}" for reason in reasons)
    return errors


def _validate_handoff_input(root, conn, task_id, record, errors):
    handoff_rel = str(record.get("handoff") or "").strip()
    handoff_hash = ""
    if handoff_rel:
        _, handoff_hash, handoff_errors = validate_handoff_record(root, conn, task_id, handoff_rel)
        errors.extend(handoff_errors)
        stamped = str(record.get("handoff_sha256") or "").strip()
        if stamped and handoff_hash and stamped.casefold() != handoff_hash.casefold():
            errors.append("HANDOFF_MUTATED_AFTER_VALIDATION")
    return handoff_hash


def transaction_expected_path_allowed(rel: str, expected: Sequence[str]) -> bool:
    rel = norm_path(rel)
    for declared in expected:
        item = norm_path(declared)
        if item.endswith("/**") and rel.startswith(item[:-3].rstrip("/") + "/"):
            return True
        if looks_like_dir(item) and rel.startswith(item.rstrip("/") + "/"):
            return True
        if rel == item:
            return True
    return False


def committed_math_asset_index(root, conn, payload):
    """Index one committed, still source-current L4 scope; issue no acceptance or credit."""
    def need(ok, reason):
        if not ok:
            raise ValueError("COMMITTED_MATH_INDEX:" + reason)
    fields = {"asset_id", "review_task_id", "done_event_id", "snapshot_sha256",
              "acceptance_transaction_id"}
    need(set(payload) == fields and type(payload["done_event_id"]) is int
         and payload["done_event_id"] > 0
         and all(type(payload[k]) is str and payload[k] for k in fields - {"done_event_id"}),
         "EXACT_SELECTOR_REQUIRED")
    task = conn.execute("SELECT * FROM tasks WHERE task_id=?",
                        (payload["review_task_id"],)).fetchone()
    event = conn.execute("SELECT * FROM events WHERE event_id=? AND event_type='TASK_DONE'",
                         (payload["done_event_id"],)).fetchone()
    need(task is not None and task["state"] == "DONE" and event is not None
         and event["task_id"] == task["task_id"] and bool(event["run_id"]), "REAL_DONE_REQUIRED")
    # DONE clears runtime ownership; reconstruct only the exact original review window.
    review = dict(task, owner_run_id=event["run_id"])
    committed = math_review_intake.validate_finish(root, conn, review)
    need(isinstance(committed, dict)
         and committed == json.loads(event["payload"]).get("math_review_committed_l4")
         and committed.get("reviewer_task_id") == event["task_id"]
         and committed.get("reviewer_run_id") == event["run_id"]
         and all(committed.get(k) == payload[k] for k in
                 ("asset_id", "snapshot_sha256", "acceptance_transaction_id")), "EXACT_COMMITTED_L4")
    card = json.loads(task["jsonl_raw"])
    # Existing intake checks the frozen snapshot and every current source pin, not L4 again.
    math_review_intake.validate_admission(root, card)
    contract = math_review_intake.strict._bound(root, card["math_review_inputs"]["contract"])
    primary = contract["asset_declarations"][0]
    module = contract["artifact_generation"]["declaration_origins"][primary]
    need(module in contract["modules"] and primary in contract["declarations"], "DECLARATION_SCOPE")
    indexed = {
        "object_id": "OBJ-CURRENT-MATH-" + committed["asset_id"],
        "asset_id": committed["asset_id"], "lean_decl": primary,
        "lean_decls": contract["declarations"], "module": module, "modules": contract["modules"],
        "label": contract["purpose"], "object_semantic": "OBJECT_SEMANTICALLY_CERTIFIED",
        "core_status": "IN_CORE", "trust": "CURRENT_MATH_ASSET_V2",
        "source_relation": "EQUIVALENT_TO_SOURCE", "domain": contract["domain"],
        "statement_track": contract["statement_track"], "accepted_scope": contract["accepted_scope"],
        "safe_for": [contract["accepted_scope"]], "not_safe_for": contract["not_safe_for"],
        "evidence": {"probe": contract["source_files"][0],
                     "handoff": [committed["acceptance"]["path"]],
                     "xcheck": committed["semantic_dossier"]["path"],
                     "committed_l4": committed, "done_event_id": event["event_id"]},
        "updated_at": event["ts"], "catalog_only": True, "scientific_credit": False,
        "notes": "Exact frozen accepted scope only. This index issues no acceptance; "
                 "reuse still requires the existing current-asset validator.",
    }
    from snapshot import validate_object
    need(not validate_object(indexed), "OBJECT_SCHEMA")
    rows = math_review_intake.public.read_rows_strict(root, "docs/registry/objects.jsonl", "object_id")
    matches = [row for row in rows.values() if row.get("object_id") == indexed["object_id"]
               or row.get("asset_id") == committed["asset_id"] or row.get("lean_decl") == primary
               or (isinstance(row.get("lean_decls"), list) and primary in row["lean_decls"])]
    need(not matches or matches == [indexed], "EXISTING_OBJECT_IMMUTABLE")
    return indexed



def transaction_operation_path(operation: dict[str, Any]) -> str:
    kind = str(operation.get("op", operation.get("operation", "")) or "").strip().upper()
    if kind in TRANSACTION_OPERATION_PATHS:
        return TRANSACTION_OPERATION_PATHS[kind]
    return str(operation.get("path") or "")


def task_status_jsonl_path(root: Path, task_id: str) -> Path:
    """Require one canonical target before an authorized status point-write."""
    rel = root_relative_path(root, TRANSACTION_OPERATION_PATHS["TASK_STATUS_UPDATE"])
    path = root / Path(rel)
    matches = sum(
        1 for row in read_jsonl_records(path)
        if isinstance(row, dict) and row.get("task_id") == task_id
    )
    if matches != 1:
        raise ValueError(f"TASK_STATUS_JSONL_IDENTITY_COUNT:{task_id}:{matches}")
    return path


def transaction_jsonl_key(kind: str, record: dict[str, Any]) -> str:
    key = TRANSACTION_OPERATION_KEYS.get(kind, "")
    return str(record.get(key) or "").strip() if key else ""


def transaction_condition_ok(
    condition: str, root: Path, conn: sqlite3.Connection
) -> tuple[bool, str]:
    token = str(condition or "").strip()
    if not token:
        return True, ""
    if token == "NO_UNKNOWN_ROOT":
        return (not root_unknown_paths(root), "root_unknown_paths")
    if token == "NO_NESTED_SLOTS":
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD' "
            "AND (LOWER(role)='nested' OR parent_slot_id<>'')"
        ).fetchone()
        return (int(row["n"] or 0) == 0, "nested_slots")
    if token.startswith("PATH_EXISTS:"):
        rel = root_relative_path(root, token.split(":", 1)[1])
        return ((root / Path(rel)).exists(), f"path_missing:{rel}")
    if token.startswith("PATH_SHA256:"):
        body = token.split(":", 1)[1]
        if "=" not in body:
            return False, "bad_path_sha256_condition"
        raw_path, wanted = body.split("=", 1)
        rel = root_relative_path(root, raw_path)
        path = root / Path(rel)
        actual = file_sha256(path) if path.is_file() else ""
        return (actual.casefold() == wanted.strip().casefold(), f"path_sha256:{rel}")
    if token.startswith("TASK_STATE:"):
        body = token.split(":", 1)[1]
        if "=" not in body:
            return False, "bad_task_state_condition"
        task_id, wanted = body.split("=", 1)
        row = conn.execute("SELECT state FROM tasks WHERE task_id=?", (task_id.strip(),)).fetchone()
        actual = str(row["state"] if row else "")
        return (actual == wanted.strip(), f"task_state:{task_id.strip()}={actual}")
    if token.startswith("ARCH_READY="):
        wanted = int(token.split("=", 1)[1].strip())
        return (architecture_ready_count(conn) == wanted, f"architecture_ready={architecture_ready_count(conn)}")
    return False, f"unknown_condition:{token}"


def new_task_retirement_error(record: dict[str, Any]) -> str:
    """Check structured fields for a genuinely new card, never historical text."""
    state = str(record.get("state") or "").strip().upper()
    if state in {"WAIT_PROMOTION", "PROMOTION", "IN_CORE"}:
        return "RETIRED_NEW_TASK_STATE:" + state
    retired_roles = {"HAND", "HANDOFF", "PROMOTE", "PROMOTION", "CORE_PROMOTION",
                     "BREAKTHROUGH_FANOUT", "RESEARCH_HANDOFF"}
    for field in ("task_class", "lane"):
        role = str(record.get(field) or "").strip().upper()
        if role in retired_roles:
            return "RETIRED_NEW_TASK_ROLE:" + field + ":" + role
    candidate = str(record.get("promotion_candidate") or "").strip().upper()
    if candidate in {"YES", "TRUE", "1"}:
        return "RETIRED_NEW_TASK_PROMOTION_CANDIDATE"
    declared = record.get("write_set") or []
    if isinstance(declared, str):
        declared = [declared]
    elif not isinstance(declared, list):
        return "NEW_TASK_WRITE_SET_NOT_LIST"
    artifact = record.get("expected_artifact")
    if isinstance(artifact, str):
        declared = [*declared, artifact]
    math_roles = {"PROOF", "LEAN", "MATH", "MATHEMATICS", "THEOREM",
                  "KERNEL", "RESEARCH", "PROOF_COMPLETION"}
    mathematical = str(record.get("task_class") or "").strip().upper() in math_roles
    for value in declared:
        path = str(value or "").strip().replace("\\", "/").lstrip("./")
        low = path.lower()
        if low == "research/handoffs" or low.startswith("research/handoffs/"):
            return "RETIRED_NEW_TASK_HANDOFF_OUTPUT:" + path
        if low.startswith("research/") and (
            mathematical or low.endswith((".lean", ".proof.md"))
        ):
            return "RETIRED_NEW_MATH_OUTPUT:" + path
    return ""


def followup_task_retirement_errors(
    conn: sqlite3.Connection, root: Path, operations: list[dict[str, Any]]
) -> list[str]:
    """Guard new IDs; canonical-only history and existing SQLite IDs are upserts."""
    if not isinstance(operations, list):
        return []  # The transaction shape validator reports this independently.
    cards = [
        operation.get("record")
        for operation in operations
        if isinstance(operation, dict)
        and str(operation.get("op", operation.get("operation", ""))).strip().upper()
        == "CREATE_FOLLOWUP_TASK"
    ]
    if not cards:
        return []
    canonical_path = root / TRANSACTION_OPERATION_PATHS["CREATE_FOLLOWUP_TASK"]
    existing_ids = {
        str(item.get("task_id") or "").strip()
        for item in read_jsonl_records(canonical_path)
    }
    errors: list[str] = []
    for card in cards:
        if not isinstance(card, dict):
            errors.append("FOLLOWUP_TASK_RECORD_NOT_OBJECT")
            continue
        task_id = str(card.get("task_id") or "").strip()
        if not task_id:
            errors.append("FOLLOWUP_TASK_ID_REQUIRED")
            continue
        if task_id in existing_ids:
            continue
        if conn.execute("SELECT 1 FROM tasks WHERE task_id=?", (task_id,)).fetchone() is not None:
            continue
        reason = new_task_retirement_error(card)
        if reason:
            errors.append(task_id + ":" + reason)
    return errors


def _parked_science_readmission(root, conn, previous, card, admission) -> bool:
    """Recognize an unchanged inactive card's canonical Main proposal, not dispatch."""
    try:
        tid = card["task_id"]
        if not (isinstance(previous, dict) and isinstance(admission, dict)
                and stage_policy.SCIENCE_TASK.fullmatch(tid)
                and previous.get("state") == "PARKED" and card.get("state") == "READY"
                and not previous.get("owner_run_id") and not card.get("owner_run_id")
                and task_contract(previous) == task_contract(card)
                and previous.get("owner_role") == card.get("owner_role")
                and admission.get("actor") == "main"
                and admission.get("state") in {"PREPARED", "VALIDATED", "APPLYING"}
                and admission.get("operations") == [{"op": "CREATE_FOLLOWUP_TASK", "record": card}]
                and not _admission_errors(admission)):
            return False
        current = conn.execute(
            "SELECT state,owner_run_id,jsonl_raw FROM tasks WHERE task_id=?", (tid,)
        ).fetchone()
        if (current is None or current["state"] != "PARKED" or current["owner_run_id"]
                or json.loads(current["jsonl_raw"]) != previous):
            return False
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='worker_leases'").fetchone():
            if conn.execute("SELECT 1 FROM worker_leases WHERE task_id=? AND state='ACTIVE'", (tid,)).fetchone():
                return False
        txid = canonical_admission_transaction_id(tid)
        if (root / "work/receipts" / (txid + ".receipt.json")).exists():
            return False
        pins, seen = card.get("source_bindings"), set()
        if not isinstance(pins, list) or not pins:
            return False
        for ref in pins:
            if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
                return False
            relative = root_relative_path(root, ref["path"])
            path = (root / relative).resolve()
            if (relative != ref["path"] or relative in seen
                    or relative not in card.get("read_set", [])
                    or not path.is_relative_to(root.resolve())
                    or file_sha256(path) != ref["sha256"]):
                return False
            seen.add(relative)
        return True
    except (OSError, ValueError, TypeError, KeyError, IndexError, sqlite3.Error):
        return False


def followup_task_stage_errors(
    conn: sqlite3.Connection, root: Path, operations: list[dict[str, Any]], *,
    admission: dict[str, Any] | None = None,
) -> list[str]:
    """Stage-check genuinely new cards; preserve existing historical identities."""
    if not isinstance(operations, list):
        return []
    cards = [op.get("record") for op in operations if isinstance(op, dict)
             and str(op.get("op", op.get("operation", ""))).strip().upper()
             == "CREATE_FOLLOWUP_TASK"]
    if not cards:
        return []
    existing = {str(item.get("task_id") or "").strip(): item
                for item in read_jsonl_records(
                    root / TRANSACTION_OPERATION_PATHS["CREATE_FOLLOWUP_TASK"])}
    errors = []
    for card in cards:
        if not isinstance(card, dict) or not str(card.get("task_id") or "").strip():
            continue  # the shape validator owns malformed records
        task_id = str(card["task_id"]).strip()
        previous = existing.get(task_id)
        if previous is None:
            old = conn.execute("SELECT jsonl_raw FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if old is not None:
                try:
                    previous = json.loads(old["jsonl_raw"] or "{}")
                except (TypeError, ValueError):
                    previous = None
        if previous == card:
            continue  # exact historical replay, not a changed admission
        readmission = _parked_science_readmission(root, conn, previous, card, admission)
        problem = p02_formal.admission_error(root, conn, card) or stage_policy.preflight_error(
            conn, root, card, proposing=True if readmission else None)
        if problem:
            errors.append(task_id + ":STAGE_POLICY:" + problem)
    return errors


def _checked_acceptance_operation(root, operation, payload, *, expected=None):
    if expected is not None:
        if (not isinstance(expected, dict) or expected.get("operation_sha256") != digest(operation)
                or not isinstance(expected.get("binding"), dict)):
            return ["L4_CHECKED_INPUTS_CHANGED"], None
        reasons, binding = basis_portfolio.validated_acceptance_inputs(root, payload, expected_binding=expected["binding"])
    else:
        reasons, binding = basis_portfolio.validated_acceptance_inputs(root, payload)
    observed = None if binding is None else {"operation_sha256": digest(operation), "binding": binding}
    return reasons, observed


def _admission_identity(operations):
    """Derive the exact identity consumed by current signed frontier cards."""
    maintenance = maintenance_admission_identity(operations)
    if maintenance is not None or not isinstance(operations, list):
        return maintenance
    subjects = []
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        kind = str(operation.get("op", operation.get("operation", ""))).strip().upper()
        card = operation.get("record")
        if kind != "CREATE_FOLLOWUP_TASK" or not isinstance(card, dict):
            continue
        tid = card.get("task_id")
        science = isinstance(tid, str) and stage_policy.SCIENCE_TASK.fullmatch(tid) is not None
        if certification_contracts.is_task_id(tid) or science:
            if operation.get("op") != "CREATE_FOLLOWUP_TASK":
                prefix = "R128" if science else "R14"
                raise ValueError(prefix + "_ADMISSION_CANONICAL_OPERATION_REQUIRED")
            subjects.append(card)
    if not subjects:
        return None
    prefix = "R128" if any(stage_policy.SCIENCE_TASK.fullmatch(card["task_id"]) for card in subjects) else "R14"
    if len(subjects) != 1 or len(operations) != 1:
        raise ValueError(prefix + "_ADMISSION_SINGLE_CREATE_REQUIRED")
    card, = subjects
    if certification_contracts.is_task_id(card["task_id"]):
        task_id = certification_contracts.parse_task(card)["task_id"]
    else:
        task_id = card["task_id"]
    return task_id, canonical_admission_transaction_id(task_id)


def _admission_errors(record):
    """The committed reader's exact identity, without granting admission."""
    errors = maintenance_admission_errors(record)
    if errors:
        return errors
    if maintenance_admission_identity(record.get("operations")) is not None:
        return []
    try:
        identity = _admission_identity(record.get("operations"))
    except ValueError as exc:
        return [str(exc)]
    if identity is None:
        return []
    task_id, transaction_id = identity
    science = stage_policy.SCIENCE_TASK.fullmatch(task_id) is not None
    prefix = "R128" if science else "R14"
    if record.get("transaction_id") != transaction_id:
        errors.append(prefix + "_ADMISSION_TRANSACTION_ID_REQUIRED:" + transaction_id)
    if record.get("task_id") != task_id:
        errors.append(prefix + "_ADMISSION_TASK_ID_MISMATCH")
    if record.get("expected_writes") != [TASK_LEDGER]:
        errors.append(prefix + "_ADMISSION_EXACT_TASK_LEDGER_REQUIRED")
    if science:
        if record.get("actor") != "main":
            errors.append("R128_ADMISSION_MAIN_ACTOR_REQUIRED")
        if record["operations"][0]["record"].get("state") != "READY":
            errors.append("R128_ADMISSION_REQUIRES_READY")
    return errors


@program_snapshot_read
def transaction_validate_record(
    root: Path, conn: sqlite3.Connection, record: dict[str, Any], *, acceptance_inputs=None
) -> tuple[list[str], str]:
    return _validate_record_inputs(root, conn, record, acceptance_inputs=acceptance_inputs)


def _validate_record_inputs(root, conn, record, *, acceptance_inputs=None,
                            prepare_l4=False, current_validation=None):
    errors: list[str] = _admission_errors(record)
    observed = {}
    errors.extend(followup_task_retirement_errors(conn, root, record.get("operations") or []))
    errors.extend(followup_task_stage_errors(conn, root, record.get("operations") or [], admission=record))
    task_id = str(record.get("task_id") or "").strip()
    if not task_id:
        errors.append("missing_task_id")
    normalized_expected = _validated_expected_writes(root, record, errors)
    operations = record.get("operations", [])
    if not isinstance(operations, list):
        errors.append("operations_not_list")
        operations = []
    proof_route_ids: set[str] = set()
    for index, operation in enumerate(operations):
        if not isinstance(operation, dict):
            errors.append(f"operation_{index}_not_object")
            continue
        kind = str(operation.get("op", operation.get("operation", "")) or "").strip().upper()
        if kind not in TRANSACTION_ALLOWED_OPS:
            errors.append(f"operation_{index}_not_whitelisted:{kind or 'EMPTY'}")
            continue
        op_path = transaction_operation_path(operation)
        if op_path and not transaction_expected_path_allowed(op_path, normalized_expected):
            errors.append(f"operation_{index}_not_expected:{op_path}")
        if op_path and (
            is_human_check_path(op_path)
            or (is_production_lease_path(op_path) and op_path not in set(TRANSACTION_OPERATION_PATHS.values()))
        ):
            errors.append(f"operation_{index}_protected_path:{op_path}")
        if kind != "TASK_STATUS_UPDATE":
            payload = operation.get("record")
            if not isinstance(payload, dict):
                errors.append(f"operation_{index}_record_not_object")
            elif not transaction_jsonl_key(kind, payload):
                errors.append(f"operation_{index}_missing_identity")
            elif kind == "ADD_PROOF_ROUTE":
                rid = str(payload.get("route_id") or "")
                if rid in proof_route_ids:
                    errors.append("DUPLICATE_PROOF_ROUTE_OPERATION:" + rid)
                proof_route_ids.add(rid)
                if not transaction_expected_path_allowed(
                    "docs/registry/PROOF_ROUTE_REGISTRY.jsonl", normalized_expected
                ):
                    errors.append("proof_route_registry_write_not_declared")
                errors.extend(validate_proof_route_append(root, payload))
            elif kind == "ACCEPT_BASE_ASSET":
                errors.extend(_base_acceptance_errors(
                    root, operation, payload, index, record, observed,
                    acceptance_inputs, prepare_l4, current_validation))
            elif kind == "INDEX_COMMITTED_MATH_ASSET":
                try:
                    committed_math_asset_index(root, conn, payload)
                except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
                    errors.append("committed_math_index:" + str(exc))
            elif kind == "CREATE_FOLLOWUP_TASK" and "math_review_inputs" in payload:
                try:
                    math_review_intake.validate_admission(root, payload)
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    errors.append("math_review_admission:" + str(exc))
            elif kind == "CREATE_FOLLOWUP_TASK" and str(payload.get("task_id", "")).startswith("TASK-LF-"):
                if payload.get("state") != "READY":
                    errors.append("PROGRAM_ADMISSION_MUST_START_READY")
                prospective = next((op.get("record") for op in record.get("operations", []) if str(op.get("op", "")).upper() == "SET_REPRODUCTION_PROGRAM"), None)
                problem = preflight_program_task(root, {"task_id": payload["task_id"], "jsonl_raw": json.dumps(payload)}, check_specification=False, manifest_override=prospective)
                if problem:
                    errors.append("PROGRAM_ADMISSION:" + problem)
                old_task = conn.execute("SELECT state FROM tasks WHERE task_id=?", (payload["task_id"],)).fetchone()
                if old_task is not None:
                    errors.append("PROGRAM_EXISTING_TASK_IMMUTABLE_USE_LIFECYCLE")
            elif kind == "REBIND_FRONTIER_AUTHORITY":
                try:
                    if record.get("state") == "COMMITTED":
                        frontier_authority.admitted_task(root, record["transaction_id"], payload["task_id"])
                    else:
                        frontier_authority.replacement(root, conn, record, payload)
                except (ValueError, OSError, KeyError, TypeError) as exc:
                    errors.append(str(exc))
            elif kind == "REVISE_PROGRAM_TASK":
                old_task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (payload.get("task_id", ""),)).fetchone()
                if old_task is None:
                    errors.append("PROGRAM_REVISION_MISSING_TASK")
                else:
                    old_raw = json.loads(old_task["jsonl_raw"] or "{}")
                    expected_old = str(payload.get("previous_spec_sha256", ""))
                    if old_raw.get("program_id") != "FINITE_P_GROUP_LITERATURE" or not expected_old or expected_old != old_raw.get("program_task_sha256"):
                        errors.append("PROGRAM_REVISION_STALE_OR_NOT_PROGRAM")
                    if old_task["state"] not in {"READY", "BLOCKED"} or str(old_task["owner_run_id"] or ""):
                        errors.append("PROGRAM_REVISION_ACTIVE_OR_TERMINAL")
                    if old_task["state"] == "BLOCKED" and old_task["blocker"] != "DEPS_UNSATISFIED":
                        errors.append("PROGRAM_REVISION_EXPLICIT_BLOCK")
                    if payload.get("state") != old_task["state"] or str(payload.get("blocker", "")) != str(old_task["blocker"] or ""):
                        errors.append("PROGRAM_REVISION_MUST_PRESERVE_STATE")
                    prospective = next((op.get("record") for op in record.get("operations", []) if str(op.get("op", "")).upper() == "SET_REPRODUCTION_PROGRAM"), None)
                    problem = preflight_program_task(root, {"task_id":payload["task_id"],"jsonl_raw":json.dumps(payload)}, check_specification=False, manifest_override=prospective)
                    if problem:
                        errors.append("PROGRAM_REVISION:" + problem)
            elif kind == "SET_REPRODUCTION_PROGRAM":
                try:
                    validate_program_replacement(root, payload)
                except (ProgramError, OSError) as exc:
                    errors.append("program_manifest:" + str(exc))
            elif kind == "UPSERT_LITERATURE_CLAIM":
                errors.extend(_validate_literature_record(dict(payload), index + 1, root, set()))
            elif kind == "UPSERT_BASE_CONTRACT":
                try:
                    portfolio = json.loads((root / "docs/registry/base_contracts.json").read_text(encoding="utf-8"))
                    portfolio["assets"] = [c for c in portfolio["assets"] if c["asset_id"] != payload["asset_id"]] + [payload]
                    validate_portfolio(portfolio)
                except (ValueError, KeyError, OSError) as exc:
                    errors.append("base_contract:" + str(exc))
        else:
            op_task = str(operation.get("task_id") or task_id).strip()
            if not op_task:
                errors.append(f"operation_{index}_missing_task_id")
            else:
                try:
                    task_status_jsonl_path(root, op_task)
                except (OSError, ValueError) as exc:
                    errors.append(f"operation_{index}:" + str(exc))
            if str(operation.get("new_state") or "").strip() == "DONE":
                problem = p02_formal.transaction_done_error(conn, op_task)
                if problem:
                    errors.append(problem)
            if not str(operation.get("expected_state") or "").strip():
                errors.append(f"operation_{index}_missing_expected_state")
            if not str(operation.get("new_state") or "").strip():
                errors.append(f"operation_{index}_missing_new_state")
            if str(operation.get("new_state") or "").strip() not in {
                "READY", "CLAIMED", "RUNNING", "BLOCKED", "DONE", "STALE",
                "FROZEN", "PARKED", "WAIT_REVIEW", "WAIT_PROMOTION", "WAIT_XCHECK",
            }:
                errors.append(f"operation_{index}_bad_new_state")
    handoff_hash = _validate_handoff_input(root, conn, task_id, record, errors)
    for name in ("preconditions", "postconditions"):
        values = record.get(name, [])
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            errors.append(f"{name}_not_string_list")
    # There is no general change witness for each filesystem, Git and SQLite input.
    # Always recompute before apply. New records must reproduce the same evidence.
    if "l4_checked_inputs" in record and record["l4_checked_inputs"] != observed:
        errors.append("L4_CHECKED_INPUTS_CHANGED")
    if acceptance_inputs is not None:
        acceptance_inputs.update(observed)
    return errors, handoff_hash
