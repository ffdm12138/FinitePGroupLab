#!/usr/bin/env python3
"""Worker handoff validation: schema, identity, ownership, path scope.

Split from core.py (which keeps shared constants, pure helpers, atomic IO,
and paths).  This block owns the handoff-specific contract: the coordinator
binds task identity, ownership, write-set scope, and the bytes hash used by a
later transaction apply.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core import (
    HANDOFF_DIR_REL,
    HANDOFF_SCHEMA_REL,
    file_sha256,
    is_human_check_path,
    is_shared_ledger_path,
    looks_like_dir,
    norm_path,
    parse_iso,
    parse_path_list,
    root_relative_path,
)

try:
    import jsonschema  # type: ignore
except Exception:
    jsonschema = None


def handoff_schema_path(root: Path) -> Path:
    return root / HANDOFF_SCHEMA_REL


def _worker_owns_handoff(
    conn: sqlite3.Connection, task_row: sqlite3.Row, worker_id: str,
    attempt_id: str, lease_id: str,
) -> bool:
    """Resolve ownership from current Main-issued leases without database writes.

    Run-shaped aliases apply only to genuinely legacy tasks with no lease or
    fence history. A stale/revoked lease must never reopen that fallback.
    Bearer authentication remains mandatory in worker_protocol.
    """
    owner = str(task_row["owner_run_id"] or "").strip()
    if not owner or str(task_row["state"] or "") not in {"CLAIMED", "RUNNING"}:
        return False
    task_id = str(task_row["task_id"])
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name IN ('worker_leases','task_fencing')"
        )}
        issued = list(conn.execute(
            "SELECT * FROM worker_leases WHERE task_id=?", (task_id,)
        )) if "worker_leases" in tables else []
        fence = conn.execute(
            "SELECT fencing_generation, current_attempt_id FROM task_fencing WHERE task_id=?",
            (task_id,),
        ).fetchone() if "task_fencing" in tables else None
        if issued:
            if "task_fencing" not in tables:
                return False
            generation = int(fence["fencing_generation"] or 0) if fence else 0
            current_attempt = str(fence["current_attempt_id"] or "") if fence else ""
            now = datetime.now(timezone.utc)
            for lease in issued:
                expires = parse_iso(str(lease["expires_at"] or ""))
                lease_attempt = str(lease["attempt_id"] or "")
                if (
                    str(lease["state"] or "").upper() == "ACTIVE"
                    and str(lease["run_id"] or "") == owner
                    and str(lease["worker_id"] or "") == worker_id
                    and (not lease_id or str(lease["lease_id"] or "") == lease_id)
                    and expires is not None and expires > now
                    and int(lease["fencing_generation"] or 0) == generation
                    and (not current_attempt or lease_attempt == current_attempt)
                    and (not attempt_id or lease_attempt == attempt_id)
                ):
                    return True
            return False
        if fence is not None or lease_id:
            return False
    except (sqlite3.Error, KeyError, IndexError, TypeError, ValueError):
        return False
    return worker_id in {owner, f"run:{owner}", f"agent:{owner}", f"worker:{owner}"} or worker_id.startswith(owner + "/")


def validate_handoff_record(
    root: Path,
    conn: Optional[sqlite3.Connection],
    task_id: str,
    handoff_rel: str,
    *,
    lease_id: str = "",
) -> tuple[dict[str, Any], str, list[str]]:
    """Validate a worker handoff and return (record, sha256, errors).

    The schema is necessary but not sufficient: the coordinator additionally
    binds task identity, ownership, path scope, and the bytes hash used by a
    later transaction apply.
    """
    errors: list[str] = []
    try:
        rel = root_relative_path(root, handoff_rel)
    except ValueError as exc:
        return {}, "", [str(exc)]
    expected_prefix = HANDOFF_DIR_REL.as_posix() + "/"
    if not rel.startswith(expected_prefix) or not rel.endswith(".json"):
        return {}, "", [f"handoff_outside_allowlist:{rel}"]
    path = root / Path(rel)
    if not path.is_file():
        return {}, "", [f"missing_handoff:{rel}"]
    try:
        raw_bytes = path.read_bytes()
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                text = raw_bytes.decode("gb18030")
            except UnicodeDecodeError as dec_exc:
                return {}, "", [f"handoff_json_invalid:UnicodeDecodeError:{dec_exc}"]
        data = json.loads(text)
    except (OSError, json.JSONDecodeError) as exc:
        return {}, "", [f"handoff_json_invalid:{type(exc).__name__}:{exc}"]
    if not isinstance(data, dict):
        return {}, "", ["handoff_not_object"]
    schema_path = handoff_schema_path(root)
    if jsonschema is not None and schema_path.is_file():
        try:
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator(schema).validate(data)
        except Exception as exc:  # jsonschema exposes several validation types
            errors.append(f"handoff_schema_invalid:{type(exc).__name__}:{exc}")
    else:
        required = {
            "task_id", "worker_id", "started_at", "finished_at", "result_status",
            "files_changed", "lean", "findings", "blockers", "suggested_followups",
            "source_impact", "literature_impact", "novelty_impact", "notes",
        }
        errors.extend(f"handoff_missing:{key}" for key in sorted(required - set(data)))
    if str(data.get("task_id") or "") != str(task_id or ""):
        errors.append("handoff_task_id_mismatch")
    worker_id = str(data.get("worker_id") or "").strip()
    if not worker_id:
        errors.append("handoff_worker_id_empty")
    for key in ("started_at", "finished_at"):
        value = str(data.get(key) or "").strip()
        if not value:
            errors.append(f"handoff_{key}_empty")
        else:
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                errors.append(f"handoff_{key}_invalid")
    try:
        if parse_iso(str(data.get("finished_at") or "")) < parse_iso(str(data.get("started_at") or "")):
            errors.append("handoff_finished_before_started")
    except (TypeError, ValueError):
        pass
    changed = data.get("files_changed")
    if not isinstance(changed, list) or not all(isinstance(item, str) for item in changed):
        errors.append("handoff_files_changed_not_string_list")
        changed = []
    task_row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone() if conn is not None else None
    if task_row is not None:
        if not _worker_owns_handoff(
            conn, task_row, worker_id, str(data.get("attempt_id") or "").strip(),
            str(lease_id or "").strip(),
        ):
            errors.append("handoff_worker_not_task_owner")
        write_set = parse_path_list(task_row["write_set"])
        for item in changed:
            try:
                changed_rel = root_relative_path(root, item)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if is_shared_ledger_path(changed_rel) or is_human_check_path(changed_rel):
                errors.append(f"handoff_shared_write_forbidden:{changed_rel}")
                continue
            allowed = False
            for declared in write_set:
                declared_rel = norm_path(declared)
                if declared_rel.endswith("/**"):
                    allowed = changed_rel.startswith(declared_rel[:-3].rstrip("/") + "/")
                elif looks_like_dir(declared_rel):
                    allowed = changed_rel.startswith(declared_rel.rstrip("/") + "/")
                else:
                    allowed = changed_rel == declared_rel
                if allowed:
                    break
            if not allowed and changed_rel != rel:
                errors.append(f"handoff_write_scope_forbidden:{changed_rel}")

    _can_advance, math_errors = validate_math_obligation_delta(
        data, conn=conn, task_id=task_id, root=root
    )
    errors.extend(math_errors)
    data["can_advance_theorem"] = _can_advance

    statement_hash = str(data.get("statement_hash") or "").strip().lower()
    if statement_hash and (len(statement_hash) != 64 or not all(c in "0123456789abcdef" for c in statement_hash)):
        errors.append("handoff_statement_hash_invalid_sha256")

    digest = file_sha256(path)
    return data, digest, errors


VALID_PROOF_KINDS = frozenset({
    "KERNEL_PROVED",
    "ORACLE",
    "REDUCTION",
    "PACKAGING",
    "COUNTEREXAMPLE",
    "INFRASTRUCTURE",
    "NONE",
})


def validate_math_obligation_delta(
    data: dict[str, Any],
    conn: Optional[sqlite3.Connection] = None,
    task_id: str = "",
    root: Optional[Path] = None,
) -> tuple[bool, list[str]]:
    """Validate mathematical debt/obligation delta from a handoff record (FPG-018 / FPG5-014).

    Returns (can_advance_theorem, errors):
    - can_advance_theorem is False if discharged_obligations is empty or proof_kind is PACKAGING/INFRASTRUCTURE/NONE.
    - Packaging tasks may achieve result_status PASS / state DONE, but cannot advance or promote theorems.
    - Discharged obligations must not intersect remaining obligations.
    - If discharged_obligations is claimed, statement_hash must be present.
    - Discharged obligations must correspond to known targets when root registry is available.
    - When database connection is provided, task existence and lease fencing are verified.
    """
    errors: list[str] = []
    raw_kind = data.get("proof_kind")
    proof_kind = str(raw_kind or "NONE").strip().upper() if raw_kind is not None else "NONE"
    if proof_kind not in VALID_PROOF_KINDS:
        errors.append(f"handoff_invalid_proof_kind:{proof_kind}")

    discharged = data.get("discharged_obligations")
    remaining = data.get("remaining_obligations")
    discharged_list = list(discharged) if isinstance(discharged, list) else []
    remaining_list = list(remaining) if isinstance(remaining, list) else []

    if discharged is not None and (not isinstance(discharged, list) or not all(isinstance(x, str) for x in discharged)):
        errors.append("handoff_discharged_obligations_not_string_list")
    if remaining is not None and (not isinstance(remaining, list) or not all(isinstance(x, str) for x in remaining)):
        errors.append("handoff_remaining_obligations_not_string_list")

    overlap = set(discharged_list) & set(remaining_list)
    if overlap:
        errors.append(f"handoff_discharged_and_remaining_overlap:{','.join(sorted(overlap))}")

    statement_hash = str(data.get("statement_hash") or "").strip().lower()
    if discharged_list and not statement_hash:
        errors.append("handoff_discharged_without_statement_hash")
    elif statement_hash and (len(statement_hash) != 64 or not all(c in "0123456789abcdef" for c in statement_hash)):
        errors.append("handoff_statement_hash_invalid_sha256")

    if proof_kind == "PACKAGING" and discharged_list:
        errors.append("handoff_packaging_task_cannot_discharge_obligations")

    for obl in discharged_list:
        if not re.match(r"^[A-Za-z0-9_.:-]+$", obl):
            errors.append(f"handoff_discharged_obligation_invalid_id:{obl}")

    if conn is not None and task_id:
        try:
            task_row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if task_row is None:
                errors.append(f"handoff_task_not_found:{task_id}")
            else:
                t_state = str(task_row["state"] or "").upper()
                if t_state in {"CANCELLED", "FAILED", "KILLED"}:
                    errors.append(f"handoff_task_state_cannot_advance:{t_state}")
                try:
                    lexp = str(task_row["lease_expires_at"] or "").strip()
                    if lexp:
                        from datetime import timezone
                        if datetime.now(timezone.utc) > datetime.fromisoformat(lexp.replace("Z", "+00:00")):
                            errors.append(f"handoff_lease_expired:{lexp}")
                except Exception:
                    pass
        except Exception:
            pass

    if root is not None and discharged_list:
        known_ids: set[str] = set()
        for rel, key in (
            (Path("docs") / "registry" / "theorems.jsonl", "theorem_id"),
            (Path("docs") / "registry" / "findings.jsonl", "finding_id"),
            (Path("docs") / "registry" / "objects.jsonl", "object_id"),
            (Path("docs") / "registry" / "conjectures.jsonl", "conjecture_id"),
        ):
            p = root / rel
            if p.is_file():
                try:
                    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                        if line.strip() and not line.startswith("#"):
                            rec = json.loads(line)
                            val = str(rec.get(key) or "").strip()
                            if val:
                                known_ids.add(val)
                except Exception:
                    pass
        if conn is not None and task_id:
            try:
                row = conn.execute("SELECT target_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
                if row and row[0]:
                    known_ids.add(str(row[0]).strip())
            except Exception:
                pass
        for obl in discharged_list:
            if known_ids and obl not in known_ids and not any(obl.startswith(k) for k in known_ids):
                errors.append(f"handoff_discharged_obligation_unknown:{obl}")

    can_advance = (
        bool(discharged_list)
        and proof_kind in {"KERNEL_PROVED", "REDUCTION", "COUNTEREXAMPLE"}
        and len(errors) == 0
    )
    math_delta_verdict = {
        "can_advance": can_advance,
        "proof_kind": proof_kind,
        "discharged": discharged_list,
        "remaining": remaining_list,
        "errors": list(errors),
    }
    if isinstance(data, dict):
        data["math_delta_verdict"] = math_delta_verdict

    return can_advance, errors
