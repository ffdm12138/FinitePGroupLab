#!/usr/bin/env python3
"""Literature ledger, stop registry and proof-route data with schema and semantic audit.

OWNED: ledger and stop-registry loading, proof-route seed records read from
       docs/registry/PROOF_ROUTE_SEEDS.json, route schema and semantic compatibility
       checks, override records, scout admissions, literature gate and route preflights.
FORBIDDEN: route or ledger records hard-coded back into Python, release and thaw
           semantics, build admission and execution, task state transitions, CLI wiring.
"""

from __future__ import annotations

from program import load_manifest, ProgramError

from program import program_snapshot_read, preflight_program_task

from build_history import dependency_status

from core import (
    Any,
    BUILD_ID_RE,
    CLAIM_FAIL,
    ControlPlaneError,
    KNOWN_ONLY_ACTIONS,
    LITERATURE_ACTIONS,
    LITERATURE_GATED_LANES,
    LITERATURE_LEDGER_REL,
    LITERATURE_NOVELTY_STATUSES,
    LITERATURE_PROVENANCE_STAGES,
    LITERATURE_STATUSES,
    LITERATURE_STATUS_NOVELTY,
    LITERATURE_STOP_REGISTRY_REL,
    Optional,
    PROOF_ROUTE_CONCLUSION_STRENGTHS,
    PROOF_ROUTE_DOMAINS,
    PROOF_ROUTE_EXCLUDED_TOPIC_FIREWALL,
    PROOF_ROUTE_REGISTRY_REL,
    PROOF_ROUTE_REQUIRED_CLASSES,
    PROOF_ROUTE_REQUIRED_FIELDS,
    PROOF_ROUTE_SEEDS_REL,
    PROOF_ROUTE_TOPICS,
    Path,
    Preflight,
    Sequence,
    _as_id_list,
    architecture_dir,
    argparse,
    atomic_write_bytes,
    datetime,
    discover_root,
    emit,
    json,
    now_iso,
    re,
    require_main_actor,
    sqlite3,
)

from policy import literature_gate_enabled, literature_unknown_scout_limit
from store import connect_read_only, read_jsonl_records


def jsonl_raw_dict(row: Any) -> dict[str, Any]:
    """Decode the task row's embedded JSONL record without importing tasks."""
    try:
        raw = row["jsonl_raw"]
    except (KeyError, IndexError, TypeError):
        raw = ""
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _row_text(row: Any, raw: dict[str, Any], key: str) -> str:
    if key in raw and raw.get(key) not in (None, ""):
        return str(raw.get(key)).strip()
    try:
        return str(row[key] or "").strip()
    except (KeyError, IndexError, TypeError):
        return str(raw.get(key) or "").strip()


def deps_satisfied(conn: sqlite3.Connection, depends_on: Sequence[str]) -> bool:
    for dep in depends_on:
        if not dep:
            continue
        row = conn.execute("SELECT state FROM tasks WHERE task_id=?", (dep,)).fetchone()
        if row is None or row["state"] != "DONE":
            return False
    return True

def parse_build_depends_on(row: sqlite3.Row) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()

    def add(item: str) -> None:
        bid = str(item or "").strip()
        if bid and bid not in seen:
            seen.add(bid)
            ids.append(bid)

    try:
        raw_col = row["build_depends_on"]
    except (KeyError, IndexError):
        raw_col = ""
    for item in _as_id_list(raw_col):
        add(item)
    rec = jsonl_raw_dict(row)
    for item in _as_id_list(rec.get("build_depends_on")):
        add(item)
    try:
        blocker = str(row["blocker"] or "")
    except (KeyError, IndexError):
        blocker = ""
    for match in BUILD_ID_RE.findall(blocker):
        add(match)
    return ids

def build_deps_satisfied(conn: sqlite3.Connection, build_ids: Sequence[str]) -> bool:
    for bid in build_ids:
        if not bid:
            continue
        if dependency_status(conn, bid) != "ACTIVE_PASS":
            return False
    return True

def _validate_literature_record(
    rec: dict[str, Any], lineno: int, root: Path, existing_claims: set[str]
) -> list[str]:
    errors: list[str] = []
    claim_id = str(rec.get("claim_id") or "").strip()
    if not claim_id:
        return [f"LINE_{lineno}:MISSING_CLAIM_ID"]
    if claim_id in existing_claims:
        errors.append(f"LINE_{lineno}:DUPLICATE:{claim_id}")
    status = str(rec.get("literature_status") or "").strip().upper()
    if status not in LITERATURE_STATUSES:
        errors.append(f"LINE_{lineno}:BAD_STATUS:{claim_id}:{status or 'EMPTY'}")
    for key in (
        "normalized_claim",
        "equivalent_forms",
        "standard_keywords",
        "parameter_domain",
        "project_targets",
        "parameter_map",
        "difference_statement",
        "next_action",
        "last_checked_at",
        "proof_route",
        "evidence_grade",
    ):
        value = rec.get(key)
        if value in (None, "", []):
            errors.append(f"LINE_{lineno}:MISSING_{key.upper()}:{claim_id}")
    for key in ("equivalent_forms", "standard_keywords", "project_targets"):
        value = rec.get(key)
        if not isinstance(value, list) or not all(
            isinstance(item, str) and item.strip() for item in value
        ):
            errors.append(f"LINE_{lineno}:BAD_{key.upper()}:{claim_id}")
    sources = rec.get("closest_sources")
    if sources is not None and not isinstance(sources, list):
        errors.append(f"LINE_{lineno}:BAD_CLOSEST_SOURCES:{claim_id}")
    elif isinstance(sources, list) and not all(isinstance(item, dict) for item in sources):
        errors.append(f"LINE_{lineno}:BAD_CLOSEST_SOURCE_ITEM:{claim_id}")
    checked = str(rec.get("last_checked_at") or "").strip()
    if checked:
        try:
            datetime.fromisoformat(checked.replace("Z", "+00:00"))
        except ValueError:
            errors.append(f"LINE_{lineno}:BAD_LAST_CHECKED_AT:{claim_id}")
    novelty_status = str(rec.get("novelty_status") or "").strip().upper()
    if novelty_status not in LITERATURE_NOVELTY_STATUSES:
        errors.append(
            f"LINE_{lineno}:BAD_NOVELTY_STATUS:{claim_id}:{novelty_status or 'EMPTY'}"
        )
    elif novelty_status not in LITERATURE_STATUS_NOVELTY.get(status, frozenset()):
        errors.append(
            f"LINE_{lineno}:STATUS_NOVELTY_MISMATCH:{claim_id}:{status}:{novelty_status}"
        )
    prov_stage = str(rec.get("provenance_stage") or "").strip().upper()
    if prov_stage:
        if prov_stage not in LITERATURE_PROVENANCE_STAGES:
            errors.append(f"LINE_{lineno}:BAD_PROVENANCE_STAGE:{claim_id}:{prov_stage}")
        else:
            if not sources or not isinstance(sources, list) or len(sources) == 0:
                errors.append(f"LINE_{lineno}:STAGE_SOURCE_FOUND_MISSING_SOURCES:{claim_id}")
            if prov_stage in {"STATEMENT_VERIFIED", "HYPOTHESES_MAPPED", "FORMALIZED"}:
                if not str(rec.get("theorem_locator") or "").strip():
                    errors.append(f"LINE_{lineno}:STAGE_STATEMENT_VERIFIED_MISSING_LOCATOR:{claim_id}")
            if prov_stage in {"HYPOTHESES_MAPPED", "FORMALIZED"}:
                pmap = rec.get("parameter_map")
                if pmap in (None, "", [], {}):
                    errors.append(f"LINE_{lineno}:STAGE_HYPOTHESES_MAPPED_MISSING_PARAMETER_MAP:{claim_id}")
            if prov_stage == "FORMALIZED":
                t_snap = rec.get("target_status_snapshot") or {}
                has_verified = any(
                    s in {"SOURCE_PROOF_FULL", "APPLICATION_DOMAIN_PROOF_FULL", "PROOF_FULL"}
                    for s in t_snap.values()
                )
                if not has_verified:
                    receipts_dir = root / "docs" / "architecture" / "receipts" / "theorems"
                    for tgt in rec.get("project_targets") or []:
                        rfile = receipts_dir / f"{tgt}.json"
                        if rfile.is_file():
                            try:
                                rdata = json.loads(rfile.read_text(encoding="utf-8"))
                                if rdata.get("receipt_verdict") == "PASS_TERMINAL_CERTIFIED":
                                    has_verified = True
                                    break
                            except Exception:
                                pass
                if not has_verified:
                    errors.append(f"LINE_{lineno}:STAGE_FORMALIZED_MISSING_VERIFIED_TARGET:{claim_id}")
    targets = rec.get("project_targets")
    if not isinstance(targets, list) or not all(
        isinstance(item, str) and item.strip() for item in targets
    ):
        errors.append(f"LINE_{lineno}:BAD_PROJECT_TARGETS:{claim_id}")
    if status != "UNKNOWN" and sources in (None, "", []):
        errors.append(f"LINE_{lineno}:MISSING_CLOSEST_SOURCES:{claim_id}")
    if status in {"EXACT_KNOWN", "COROLLARY_OF_KNOWN"} and not str(
        rec.get("theorem_locator") or ""
    ).strip():
        errors.append(f"LINE_{lineno}:MISSING_THEOREM_LOCATOR:{claim_id}")
    if status in {"SEARCHED_NO_MATCH", "POSSIBLY_NEW"} and not str(
        rec.get("search_scope") or ""
    ).strip():
        errors.append(f"LINE_{lineno}:MISSING_SEARCH_SCOPE:{claim_id}")
    rec["literature_status"] = status
    rec["novelty_status"] = novelty_status
    return errors


def load_literature_ledger(root: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Load and validate the canonical Literature Gate ledger.

    The ledger is evidence/planning metadata, never a mathematical axiom.  A
    valid row tells the scheduler whether to scout, translate/formalize a known
    result, or explore only the explicitly recorded difference.
    """
    path = root / LITERATURE_LEDGER_REL
    rows: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    if not path.is_file():
        return rows, ["MISSING_LEDGER"]
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError as exc:
            errors.append(f"LINE_{lineno}:JSON:{exc.msg}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"LINE_{lineno}:NOT_OBJECT")
            continue
        row_errors = _validate_literature_record(rec, lineno, root, set(rows.keys()))
        errors.extend(row_errors)
        claim_id = str(rec.get("claim_id") or "").strip()
        if claim_id and claim_id not in rows:
            rows[claim_id] = rec
    known_targets: set[str] = set()
    saw_target_registry = False
    for rel, key in (
        (Path("docs") / "registry" / "theorems.jsonl", "theorem_id"),
        (Path("docs") / "registry" / "objects.jsonl", "object_id"),
        (Path("docs") / "registry" / "conjectures.jsonl", "conjecture_id"),
    ):
        registry_path = root / rel
        if not registry_path.is_file():
            continue
        saw_target_registry = True
        try:
            for item in read_jsonl_records(registry_path):
                target_id = str(item.get(key) or "").strip()
                if target_id:
                    known_targets.add(target_id)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"TARGET_REGISTRY:{rel.as_posix()}:{type(exc).__name__}")
    program_path = root / "docs/registry/reproduction_program.json"
    if program_path.is_file():
        try:
            known_targets.update(t["target_id"] for t in load_manifest(root)["targets"])
            saw_target_registry = True
        except (ProgramError, OSError) as exc:
            errors.append("PROGRAM_TARGET_REGISTRY:" + str(exc))
    if saw_target_registry:
        for claim_id, rec in rows.items():
            for target_id in rec.get("project_targets") or []:
                if target_id not in known_targets:
                    errors.append(f"UNKNOWN_PROJECT_TARGET:{claim_id}:{target_id}")
    shadow_reg = root / "docs" / "registry" / "literature_ledger.jsonl"
    if shadow_reg.is_file() and shadow_reg.resolve() != path.resolve():
        if shadow_reg.read_bytes() != path.read_bytes():
            errors.append("SHADOW_LITERATURE_LEDGER_DRIFT")
    return rows, errors

def load_literature_stop_registry(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Load the machine STOP-LIST projection used by claim preflight."""
    path = root / LITERATURE_STOP_REGISTRY_REL
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    if not path.is_file():
        return rows, ["MISSING_STOP_REGISTRY"]
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError as exc:
            errors.append(f"LINE_{lineno}:JSON:{exc.msg}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"LINE_{lineno}:NOT_OBJECT")
            continue
        stop_id = str(rec.get("stop_id") or "").strip()
        patterns = rec.get("patterns")
        allowed = rec.get("allowed_actions")
        if not stop_id:
            errors.append(f"LINE_{lineno}:MISSING_STOP_ID")
            continue
        if not isinstance(patterns, list) or not all(
            isinstance(item, str) and item.strip() for item in patterns
        ):
            errors.append(f"LINE_{lineno}:BAD_PATTERNS:{stop_id}")
        if not isinstance(allowed, list) or not all(
            isinstance(item, str) and item.strip().upper() in LITERATURE_ACTIONS
            for item in allowed
        ):
            errors.append(f"LINE_{lineno}:BAD_ALLOWED_ACTIONS:{stop_id}")
        rec["stop_id"] = stop_id
        rec["patterns"] = [str(item).strip().casefold() for item in patterns or []]
        rec["allowed_actions"] = [str(item).strip().upper() for item in allowed or []]
        rows.append(rec)
    return rows, errors

def proof_route_correction_bundle(route_ids: list[str], registry: dict[str, dict[str, Any]]) -> list[str]:
    """Expand route ids with every route that corrects them.

    A corrected source must never be consumed without its corrigendum, so the
    bundle is added automatically and is not optional.
    """
    expanded: list[str] = []
    queue = [str(x) for x in route_ids]
    seen: set[str] = set()
    while queue:
        rid = queue.pop(0)
        if rid in seen:
            continue
        seen.add(rid)
        expanded.append(rid)
        rec = registry.get(rid) or {}
        for extra in rec.get("correction_bundle") or []:
            extra = str(extra)
            if extra and extra not in seen:
                queue.append(extra)
        for extra in rec.get("corrected_by") or []:
            extra = str(extra)
            if extra and extra not in seen:
                queue.append(extra)
    return expanded

def proof_route_semantic_compatible(
    route: dict[str, Any], required_topics: list[str]
) -> tuple[bool, str]:
    """Topic/domain compatibility between a route and a task's requirements."""
    topics = {str(x).strip().upper() for x in route.get("topics") or []}
    excluded_topics = {str(x).strip().upper() for x in route.get("excluded_topics") or []}
    excluded_domains = {str(x).strip().upper() for x in route.get("excluded_domains") or []}
    wanted = [str(x).strip().upper() for x in required_topics if str(x).strip()]
    if not wanted:
        return True, "NO_REQUIRED_TOPICS"
    if not topics:
        return False, "ROUTE_HAS_NO_TOPICS"
    for topic in wanted:
        if topic in excluded_topics:
            return False, f"TOPIC_EXCLUDED_BY_ROUTE:{topic}"
        for route_topic in topics:
            firewall = PROOF_ROUTE_EXCLUDED_TOPIC_FIREWALL.get(route_topic, frozenset())
            if topic in firewall:
                return False, f"TOPIC_FIREWALL:{route_topic}:{topic}"
        if topic in excluded_domains:
            return False, f"DOMAIN_EXCLUDED_BY_ROUTE:{topic}"
    return True, "COMPATIBLE"

def task_semantic_raw(row: Any) -> dict[str, Any]:
    """Recover the original task record behind a sqlite row or a projected row.

    ``rec_to_row`` only projects scheduler columns, so semantic fields such as
    ``required_topics`` must be read back from the stored raw record.
    """
    if isinstance(row, dict):
        blob = row.get("jsonl_raw")
        if blob:
            try:
                loaded = json.loads(blob)
                if isinstance(loaded, dict):
                    return loaded
            except (TypeError, json.JSONDecodeError):
                pass
        return row
    return jsonl_raw_dict(row)

def proof_route_semantic_preflight(
    row: Any, root: Optional[Path] = None
) -> Optional[Preflight]:
    """Structured-topic gate layered on top of the ID-existence preflight."""
    base = proof_route_preflight(row, root)
    if base is not None:
        return base
    if not proof_route_required(row):
        return None
    if root is None:
        root = discover_root()
    registry, errors = load_proof_route_registry(root)
    if errors:
        return Preflight(False, "PROOF_ROUTE_SEMANTIC_UNRESOLVED", "REGISTRY_INVALID:" + errors[0])
    raw = task_semantic_raw(row)
    required_topics = _as_id_list(raw.get("required_topics") or [])
    if not required_topics:
        return None
    routes = proof_route_correction_bundle(proof_route_ids(row), registry)
    for rid in routes:
        route = registry.get(rid)
        if route is None:
            return Preflight(False, "PROOF_ROUTE_UNRESOLVED", "UNKNOWN_ROUTE_ID:" + rid)
        ok, reason = proof_route_semantic_compatible(route, required_topics)
        if not ok:
            override = str(raw.get("semantic_override_reason") or "").strip() if isinstance(raw, dict) else ""
            if override:
                record_proof_route_override(
                    str(row["task_id"]) if not isinstance(row, dict) else str(row.get("task_id") or ""),
                    rid, reason, override, root,
                )
                continue
            return Preflight(False, "PROOF_ROUTE_SEMANTIC_MISMATCH", f"{rid}:{reason}")
    return None

def record_proof_route_override(
    task_id: str, route_id: str, reason: str, override: str, root: Optional[Path]
) -> None:
    """Persist every manual semantic override for Auditor review."""
    root = root or discover_root()
    path = architecture_dir(root) / "PROOF_ROUTE_OVERRIDES.jsonl"
    line = json.dumps(
        {
            "schema_version": "PROOF_ROUTE_OVERRIDE_V1",
            "recorded_at": now_iso(),
            "task_id": str(task_id or ""),
            "route_id": str(route_id or ""),
            "machine_reason": str(reason or ""),
            "semantic_override_reason": str(override or ""),
            "auditor_review_required": True,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass

def proof_route_seed_records(root: Optional[Path] = None) -> list[dict[str, Any]]:
    """Load canonical proof-route seeds from the explicitly selected repository."""
    path = (Path(root) if root is not None else discover_root()) / PROOF_ROUTE_SEEDS_REL
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlPlaneError(f"PROOF_ROUTE_SEEDS_READ_FAILED:{type(exc).__name__}:{exc}") from exc
    if not isinstance(payload, list) or not all(isinstance(row, dict) for row in payload):
        raise ControlPlaneError("PROOF_ROUTE_SEEDS_SCHEMA_INVALID")
    return [dict(row) for row in payload]


def load_proof_route_registry(
    root: Path, *, additional_records: Optional[list[dict[str, Any]]] = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    path = root / PROOF_ROUTE_REGISTRY_REL
    rows: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    if not path.is_file():
        return rows, ["MISSING_PROOF_ROUTE_REGISTRY"]
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return rows, [f"REGISTRY_READ:{type(exc).__name__}:{exc}"]
    if additional_records:
        lines.extend(json.dumps(row, ensure_ascii=False) for row in additional_records)
    ledger, ledger_errors = load_literature_ledger(root)
    stops, stop_errors = load_literature_stop_registry(root)
    stop_ids = {str(r.get("stop_id") or "") for r in stops}
    for lineno, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"LINE_{lineno}:JSON:{exc.msg}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"LINE_{lineno}:NOT_OBJECT")
            continue
        rid = str(rec.get("route_id") or "").strip()
        if not rid:
            errors.append(f"LINE_{lineno}:MISSING_ROUTE_ID")
            continue
        if rid in rows:
            errors.append(f"LINE_{lineno}:DUPLICATE_ROUTE_ID:{rid}")
            continue
        for key in PROOF_ROUTE_REQUIRED_FIELDS:
            if key in {"literature_claim_id", "excluded_domains", "excluded_topics"}:
                continue
            value = rec.get(key)
            if value in (None, "", []):
                errors.append(f"LINE_{lineno}:MISSING_{key.upper()}:{rid}")
        for key in (
            "hypotheses", "proof_ingredients", "applicable_task_classes",
            "covered_nodes", "not_covered", "topics", "supported_domains",
            "excluded_domains", "excluded_topics",
        ):
            if not isinstance(rec.get(key), list):
                errors.append(f"LINE_{lineno}:BAD_{key.upper()}:{rid}")
            elif key in {"topics", "supported_domains", "excluded_domains", "excluded_topics"}:
                bad = [str(x) for x in rec.get(key) or [] if not str(x).strip()]
                if bad:
                    errors.append(f"LINE_{lineno}:EMPTY_{key.upper()}_ENTRY:{rid}")
            elif not all(str(x).strip() for x in rec.get(key) or []):
                errors.append(f"LINE_{lineno}:BAD_{key.upper()}:{rid}")
        topics = [str(x).strip().upper() for x in rec.get("topics") or []]
        unknown_topics = [x for x in topics if x not in PROOF_ROUTE_TOPICS]
        if unknown_topics:
            errors.append(f"LINE_{lineno}:UNKNOWN_TOPIC:{rid}:{','.join(unknown_topics)}")
        domains = [str(x).strip().upper() for x in rec.get("supported_domains") or []]
        unknown_domains = [x for x in domains if x not in PROOF_ROUTE_DOMAINS]
        if unknown_domains:
            errors.append(f"LINE_{lineno}:UNKNOWN_DOMAIN:{rid}:{','.join(unknown_domains)}")
        for x in [str(v).strip().upper() for v in rec.get("excluded_domains") or []]:
            if x not in PROOF_ROUTE_DOMAINS:
                errors.append(f"LINE_{lineno}:UNKNOWN_EXCLUDED_DOMAIN:{rid}:{x}")
        for x in [str(v).strip().upper() for v in rec.get("excluded_topics") or []]:
            if x not in PROOF_ROUTE_TOPICS:
                errors.append(f"LINE_{lineno}:UNKNOWN_EXCLUDED_TOPIC:{rid}:{x}")
        strength = str(rec.get("conclusion_strength") or "").strip().upper()
        if strength not in PROOF_ROUTE_CONCLUSION_STRENGTHS:
            errors.append(f"LINE_{lineno}:BAD_CONCLUSION_STRENGTH:{rid}:{strength or 'EMPTY'}")
        # A corrected source must never stand alone.
        for target in rec.get("corrects") or []:
            if not isinstance(target, str) or not target.strip():
                errors.append(f"LINE_{lineno}:BAD_CORRECTS:{rid}")
        for target in rec.get("corrected_by") or []:
            if not isinstance(target, str) or not target.strip():
                errors.append(f"LINE_{lineno}:BAD_CORRECTED_BY:{rid}")
        claim = str(rec.get("literature_claim_id") or "").strip()
        if claim and claim not in ledger:
            errors.append(f"LINE_{lineno}:UNKNOWN_CLAIM:{rid}:{claim}")
        stop_id = str(rec.get("stop_id") or "").strip()
        if stop_id and stop_id not in stop_ids:
            errors.append(f"LINE_{lineno}:UNKNOWN_STOP:{rid}:{stop_id}")
        rows[rid] = rec
    for rid, rec in sorted(rows.items()):
        for target in rec.get("corrected_by") or []:
            if str(target) not in rows:
                errors.append(f"UNKNOWN_CORRECTED_BY_TARGET:{rid}:{target}")
        for target in rec.get("correction_bundle") or []:
            if str(target) not in rows:
                errors.append(f"UNKNOWN_CORRECTION_BUNDLE_MEMBER:{rid}:{target}")
        for target in rec.get("corrects") or []:
            if str(target) not in rows:
                errors.append(f"UNKNOWN_CORRECTS_TARGET:{rid}:{target}")
            elif rid not in (rows.get(str(target)) or {}).get("corrected_by", []):
                errors.append(f"CORRECTION_LINK_NOT_SYMMETRIC:{rid}:{target}")
        for target in rec.get("corrected_by") or []:
            if rid not in (rows.get(str(target)) or {}).get("corrects", []):
                errors.append(f"CORRECTION_LINK_NOT_SYMMETRIC:{target}:{rid}")
    if ledger_errors:
        errors.extend("LEDGER:" + item for item in ledger_errors)
    if stop_errors:
        errors.extend("STOP:" + item for item in stop_errors)
    return rows, errors

def validate_proof_route_append(root: Path, record: dict[str, Any]) -> list[str]:
    """Validate append-only internal guidance with exact source identities.

    This is admission of a proof route, never certification of the mathematical
    result. The ordinary route schema/semantic compatibility gates remain intact.
    """
    import hashlib
    from pathlib import PurePosixPath
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["PROOF_ROUTE_NOT_OBJECT"]
    rid = str(record.get("route_id") or "")
    if not re.fullmatch(r"PROOF-[A-Z0-9][A-Z0-9_.:-]{2,100}", rid):
        errors.append("PROOF_ROUTE_ID")
    if record.get("status") != "INTERNAL_ELEMENTARY_GUIDANCE":
        errors.append("INTERNAL_ELEMENTARY_GUIDANCE_REQUIRED")
    if record.get("literature_claim_id") or record.get("stop_id"):
        errors.append("INTERNAL_ROUTE_CANNOT_INVENT_PUBLISHED_ATTRIBUTION")
    sources = record.get("source_artifacts")
    if not isinstance(sources, list) or not 1 <= len(sources) <= 32:
        errors.append("BOUND_SOURCE_ARTIFACTS_REQUIRED")
        sources = []
    seen = set()
    for source in sources:
        if not isinstance(source, dict) or set(source) != {"path", "sha256"}:
            errors.append("SOURCE_ARTIFACT_REFERENCE_SCHEMA")
            continue
        rel, sha = source["path"], source["sha256"]
        if not isinstance(rel, str) or not isinstance(sha, str):
            errors.append("SOURCE_ARTIFACT_REFERENCE_TYPES")
            continue
        pure = PurePosixPath(rel)
        if (not rel or not pure.parts or pure.is_absolute() or ".." in pure.parts or ":" in rel
            or "\\" in rel or rel in seen or not re.fullmatch(r"[0-9a-f]{64}", sha)):
            errors.append("SOURCE_ARTIFACT_PATH_OR_SHA")
            continue
        seen.add(rel)
        path = (root / rel).resolve()
        if not path.is_relative_to(root.resolve()) or pure.parts[0] in {".coord", ".git"}:
            errors.append("SOURCE_ARTIFACT_PROTECTED_OR_ESCAPE")
            continue
        try:
            if hashlib.sha256(path.read_bytes()).hexdigest() != sha:
                errors.append("SOURCE_ARTIFACT_SHA_MISMATCH:" + rel)
        except OSError:
            errors.append("SOURCE_ARTIFACT_MISSING:" + rel)
    try:
        seeds = proof_route_seed_records(root)
        old, old_errors = load_proof_route_registry(root)
    except (OSError, ValueError, ControlPlaneError) as exc:
        return errors + ["EXISTING_PROOF_ROUTES_INVALID:" + str(exc)]
    errors.extend("EXISTING:" + error for error in old_errors)
    seed_map = {str(row.get("route_id") or ""): row for row in seeds}
    if len(seed_map) != len(seeds) or "" in seed_map:
        errors.append("SEED_IDS_AMBIGUOUS")
    if seed_map != old:
        errors.append("SEED_REGISTRY_SEMANTIC_DRIFT")
    if rid in seed_map:
        if seed_map[rid] != record:
            errors.append("EXISTING_PROOF_ROUTE_IMMUTABLE")
    else:
        _, prospective_errors = load_proof_route_registry(root, additional_records=[record])
        errors.extend("PROSPECTIVE:" + error for error in prospective_errors)
    return errors


def append_proof_route(root: Path, record: dict[str, Any]) -> list[str]:
    """Called only inside the existing Main transaction's dual-file journal."""
    failures = validate_proof_route_append(root, record)
    if failures:
        raise ValueError("PROOF_ROUTE_APPEND_REFUSED:" + ";".join(failures[:12]))
    seeds = proof_route_seed_records(root)
    if any(row.get("route_id") == record["route_id"] for row in seeds):
        return []
    seed_path, registry_path = root / PROOF_ROUTE_SEEDS_REL, root / PROOF_ROUTE_REGISTRY_REL
    old = seed_path.read_bytes()
    text = old.decode("utf-8")
    match = re.search(r"\]\s*\Z", text)
    if match is None:
        raise ValueError("SEED_JSON_ARRAY_TERMINATOR")
    close = match.start()
    prefix = text[:close]
    stripped = prefix.rstrip()
    space = prefix[len(stripped):]
    encoded = json.dumps(record, ensure_ascii=False, indent=2)
    indented = "\n".join("  " + line for line in encoded.splitlines())
    new = stripped + ("," if seeds else "") + (space or "\n") + indented + "\n" + text[close:]
    if json.loads(new) != [*seeds, record]:
        raise ValueError("SEED_APPEND_CHANGED_EXISTING_RECORD")
    registry_before = registry_path.read_bytes()
    registry_after = registry_before + (b"" if not registry_before or registry_before.endswith(b"\n") else b"\n")
    registry_after += (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    atomic_write_bytes(seed_path, new.encode("utf-8"))
    atomic_write_bytes(registry_path, registry_after)
    return [PROOF_ROUTE_SEEDS_REL.as_posix(), PROOF_ROUTE_REGISTRY_REL.as_posix()]


def cmd_proof_route_registry(args: argparse.Namespace) -> int:
    if not require_main_actor(args, "proof_route_registry"):
        return CLAIM_FAIL
    root = Path(args.root)
    action = str(getattr(args, "registry_action", "write") or "write").lower()
    path = root / PROOF_ROUTE_REGISTRY_REL
    if action == "write":
        records = proof_route_seed_records(root)
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(path, ("\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in records) + "\n").encode("utf-8"))
    routes, errors = load_proof_route_registry(root)
    emit(f"PROOF_ROUTE_REGISTRY={path}")
    emit(f"PROOF_ROUTE_ROWS={len(routes)}")
    emit(f"PROOF_ROUTE_ERRORS={len(errors)}")
    for error in errors[:40]:
        emit("PROOF_ROUTE_ERROR=" + error)
    return 1 if errors else 0

def ensure_literature_scout_admissions(
    conn: sqlite3.Connection, root: Path
) -> list[tuple[str, str]]:
    """Admit at most two stable scout identities per UNKNOWN claim.

    Admission is written once and then reused.  A later priority change or a
    newly inserted card cannot rotate an already admitted identity.
    """
    ledger, errors = load_literature_ledger(root)
    if errors:
        return []
    limit = literature_unknown_scout_limit(root)
    admitted: list[tuple[str, str]] = []
    for claim_id, rec in ledger.items():
        if str(rec.get("literature_status") or "").upper() != "UNKNOWN":
            continue
        existing = [
            str(row["task_id"])
            for row in conn.execute(
                "SELECT task_id FROM literature_scout_admissions "
                "WHERE claim_id=? ORDER BY admitted_at, task_id",
                (claim_id,),
            )
        ]
        if len(existing) >= limit:
            continue
        candidates = conn.execute(
            "SELECT task_id FROM tasks WHERE literature_claim_id=? "
            "AND literature_action='LITERATURE_SCOUT' "
            "AND state NOT IN ('DEAD','FROZEN') "
            "ORDER BY priority ASC, task_id ASC",
            (claim_id,),
        ).fetchall()
        for row in candidates:
            task_id = str(row["task_id"] or "")
            if not task_id or task_id in existing:
                continue
            if len(existing) >= limit:
                break
            conn.execute(
                "INSERT OR IGNORE INTO literature_scout_admissions "
                "(claim_id, task_id, admitted_at) VALUES(?,?,?)",
                (claim_id, task_id, now_iso()),
            )
            existing.append(task_id)
            admitted.append((claim_id, task_id))
    return admitted

def literature_scout_admission_ids(
    conn: sqlite3.Connection, claim_id: str
) -> set[str]:
    return {
        str(row["task_id"])
        for row in conn.execute(
            "SELECT task_id FROM literature_scout_admissions WHERE claim_id=?",
            (claim_id,),
        )
    }

def literature_scout_unadmitted(
    conn: sqlite3.Connection, root: Path, *, parked_only: bool = False
) -> list[tuple[str, str]]:
    """Report unadmitted live scouts, or separately inspect parked warnings.

    PARKED work is not executable. Its old admission absence remains visible but
    cannot invalidate the live gate; claim still enforces persistent admission.
    """
    ledger, errors = load_literature_ledger(root)
    if errors:
        return []
    out: list[tuple[str, str]] = []
    for claim_id, rec in ledger.items():
        if str(rec.get("literature_status") or "").upper() != "UNKNOWN":
            continue
        admitted = literature_scout_admission_ids(conn, claim_id)
        for row in conn.execute(
            "SELECT task_id, state FROM tasks WHERE literature_claim_id=? "
            "AND literature_action='LITERATURE_SCOUT' "
            + ("AND state='PARKED' " if parked_only else "AND state NOT IN ('DEAD','FROZEN','PARKED') ")
            + "ORDER BY priority, task_id",
            (claim_id,),
        ):
            task_id = str(row["task_id"] or "")
            if task_id not in admitted:
                out.append((claim_id, task_id))
    return out

def literature_stop_preflight(
    conn: sqlite3.Connection, row: sqlite3.Row, root: Path
) -> Optional[Preflight]:
    """Block only an explicitly routed STOP entry.

    Text patterns are discovery hints only.  They are deliberately not a
    truth source: a card must carry a structured literature_route_ids list
    before a STOP entry can affect claimability.
    """
    stops, errors = load_literature_stop_registry(root)
    if errors and errors != ["MISSING_STOP_REGISTRY"]:
        return Preflight(False, "LIT_STOP", "STOP_REGISTRY_INVALID:" + errors[0])
    if not stops:
        return None
    raw = jsonl_raw_dict(row)
    route_ids = _as_id_list(
        raw.get("literature_route_ids", raw.get("proof_route_ids"))
    )
    if not route_ids:
        try:
            route_ids = _as_id_list(row["literature_route_ids"])
        except (KeyError, IndexError):
            route_ids = []
    matched = [rec for rec in stops if str(rec.get("stop_id") or "") in route_ids]
    if not matched:
        return None
    action = _row_text(row, raw, "literature_action").upper()
    claim_id = _row_text(row, raw, "literature_claim_id")
    if action in {
        action_name
        for rec in matched
        for action_name in rec.get("allowed_actions", [])
    }:
        return None
    if action == "LITERATURE_SCOUT" and claim_id:
        ledger, _ledger_errors = load_literature_ledger(root)
        if str(ledger.get(claim_id, {}).get("literature_status") or "").upper() == "UNKNOWN":
            return None
    if action == "DIFFERENCE_EXPLORATION" and claim_id:
        ledger, _ledger_errors = load_literature_ledger(root)
        rec = ledger.get(claim_id, {})
        if (
            str(rec.get("literature_status") or "").upper()
            in {"FRAMEWORK_KNOWN", "ADJACENT", "SEARCHED_NO_MATCH", "POSSIBLY_NEW"}
            and str(rec.get("difference_statement") or "").strip()
        ):
            return None
    stop_ids = ",".join(str(rec.get("stop_id") or "") for rec in matched)
    return Preflight(False, "LIT_STOP", f"{stop_ids}:{action or 'MISSING_ACTION'}")

def proof_route_ids(row: sqlite3.Row) -> list[str]:
    """Read the structured proof/literature route field from the task record."""
    raw = jsonl_raw_dict(row)
    value = raw.get("literature_route_ids", raw.get("proof_route_ids"))
    if value in (None, "", []):
        try:
            value = row["literature_route_ids"]
        except (KeyError, IndexError):
            value = ""
    return _as_id_list(value)

def proof_route_required(row: sqlite3.Row) -> bool:
    """Return true for substantive proof cards, false for pure glue by default."""
    try:
        explicit = int(row["requires_proof_route"])
    except (KeyError, IndexError, TypeError, ValueError):
        explicit = -1
    if explicit in {0, 1}:
        return explicit == 1
    lane = str(row["lane"] or "").strip().lower()
    task_class = str(row["task_class"] or "").strip().upper()
    glue = {
        "IMPORT", "NOTATION", "API_BRIDGE", "DECLARATION_WIRING", "FORMAT",
        "SYNTAX_GLUE", "LEANPREP", "XCHECK", "SYNTH", "SYNTHESIS",
    }
    if task_class in glue:
        return False
    return lane in {"source", "semantic", "proof"} or task_class in PROOF_ROUTE_REQUIRED_CLASSES

def proof_route_preflight(row: sqlite3.Row, root: Optional[Path] = None) -> Optional[Preflight]:
    if not proof_route_required(row):
        return None
    routes = proof_route_ids(row)
    if not routes:
        return Preflight(False, "PROOF_ROUTE_REQUIRED", "MISSING_STRUCTURED_PROOF_ROUTE_ID")
    bad = [item for item in routes if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{2,127}", item)]
    if bad:
        return Preflight(False, "PROOF_ROUTE_UNRESOLVED", "BAD_ROUTE_ID:" + ",".join(bad))
    if root is None:
        root = discover_root()
    if root is not None:
        registry, errors = load_proof_route_registry(root)
        if errors:
            return Preflight(False, "PROOF_ROUTE_UNRESOLVED", "REGISTRY_INVALID:" + errors[0])
        missing = [item for item in routes if item not in registry]
        if missing:
            return Preflight(False, "PROOF_ROUTE_UNRESOLVED", "UNKNOWN_ROUTE_ID:" + ",".join(missing))
    return None

def literature_claim_semantic_gate(rec: dict[str, Any]) -> tuple[bool, str]:
    """M11/M12: block SOURCE_INTAKE → PROOF_EXTRACTION on semantic mismatch.

    A card may advance to formal extraction only when normalized_claim is not
    marked incomplete/mismatched and the project target is not a mis-attached
    route.  ``difference_statement`` / ``notes`` flags of M11/M12 force REVALIDATE.
    """
    if not isinstance(rec, dict):
        return False, "LIT_RECORD_INVALID"
    blob = " ".join(
        str(rec.get(k) or "")
        for k in ("normalized_claim", "difference_statement", "notes", "literature_status")
    ).upper()
    # M11/M12 markers written by the audit repairs.
    if "M11 CORRECTED" in blob or "MIS-ATTACH" in blob or "WRONG-ROUTE" in blob:
        return False, "LIT_SEMANTIC_MISATTACH_REVALIDATE"
    if "M12 CORRECTED" in blob or "EXACT_MATCH IS WITHDRAWN" in blob or "OMITTED" in blob:
        return False, "LIT_CLASSIFICATION_INCOMPLETE"
    if "NOT AN" in blob and "COUNTING" in blob:
        return False, "LIT_ROUTE_SPLIT_REQUIRED"
    status = str(rec.get("literature_status") or "").upper()
    if status in {"PARTIAL_CLASSIFICATION_SUMMARY", "ADJACENT_AUX_REVALIDATE"}:
        return False, "LIT_STATUS_REVALIDATE"
    action = str(rec.get("next_action") or "").upper()
    if "REVALIDATE" in action:
        return False, "LIT_NEXT_ACTION_REVALIDATE"
    return True, "LIT_GATE_OK"


def literature_recommended_action(rec: dict[str, Any]) -> str:
    """Choose the first machine-known action named by a ledger next_action."""
    ok, reason = literature_claim_semantic_gate(rec)
    if not ok and "PROOF_EXTRACTION" in str(rec.get("next_action") or "").upper():
        return "LITERATURE_XCHECK"
    text = str(rec.get("next_action") or "").upper()
    for action in (
        "PARAMETER_TRANSLATION",
        "PROOF_EXTRACTION",
        "FORMALIZE",
        "SOURCE_INTAKE",
        "LITERATURE_XCHECK",
    ):
        if action in text:
            return action
    status = str(rec.get("literature_status") or "").upper()
    return "PARAMETER_TRANSLATION" if status == "COROLLARY_OF_KNOWN" else "PROOF_EXTRACTION"

def redirect_known_literature_tasks(
    conn: sqlite3.Connection, root: Path
) -> list[tuple[str, str, str]]:
    """Normalize raw known-literature exploration cards before parking/dispatch.

    The raw task remains the audit trail: only its action/state mirror changes.
    Project-specific residuals use a separate ADJACENT/FRAMEWORK claim and are
    intentionally not rewritten.
    """
    ledger, errors = load_literature_ledger(root)
    if errors:
        return []
    redirected: list[tuple[str, str, str]] = []
    for row in conn.execute(
        "SELECT * FROM tasks WHERE literature_action='DIFFERENCE_EXPLORATION' "
        "AND state IN ('READY','PARKED','BLOCKED')"
    ).fetchall():
        raw = jsonl_raw_dict(row)
        claim_id = _row_text(row, raw, "literature_claim_id")
        rec = ledger.get(claim_id)
        if rec is None:
            continue
        status = str(rec.get("literature_status") or "").upper()
        if status not in {"EXACT_KNOWN", "COROLLARY_OF_KNOWN"}:
            continue
        old_action = _row_text(row, raw, "literature_action").upper()
        new_action = literature_recommended_action(rec)
        if new_action not in KNOWN_ONLY_ACTIONS:
            continue
        state = str(row["state"] or "READY")
        blocker = str(row["blocker"] or "")
        new_state = state
        new_blocker = blocker
        if state == "PARKED" and blocker.upper().startswith("LIT_"):
            new_state = "READY"
            new_blocker = ""
        raw["literature_action"] = new_action
        raw["state"] = new_state
        raw["blocker"] = new_blocker
        conn.execute(
            "UPDATE tasks SET literature_action=?, state=?, blocker=?, jsonl_raw=? "
            "WHERE task_id=?",
            (
                new_action,
                new_state,
                new_blocker,
                json.dumps(raw, ensure_ascii=False),
                str(row["task_id"]),
            ),
        )
        redirected.append((str(row["task_id"]), old_action, new_action))
    return redirected

def literature_gate_preflight(
    conn: sqlite3.Connection, row: sqlite3.Row, root: Path
) -> Optional[Preflight]:
    """Return a blocking Preflight for a Literature Gate violation, else None."""
    program_error = preflight_program_task(root, row)
    if program_error:
        return Preflight(False, "PROGRAM_GATE", program_error)
    proof_pf = proof_route_preflight(row, root)
    if proof_pf is not None:
        return proof_pf
    if not literature_gate_enabled(root):
        return None
    stop_pf = literature_stop_preflight(conn, row, root)
    if stop_pf is not None:
        return stop_pf
    lane = str(row["lane"] or "").strip().lower()
    claim_id = _row_text(row, jsonl_raw_dict(row), "literature_claim_id")
    action = _row_text(row, jsonl_raw_dict(row), "literature_action").upper()
    gated = lane in LITERATURE_GATED_LANES or bool(claim_id) or bool(action)
    if not gated:
        return None
    if not claim_id:
        return Preflight(False, "LIT_GATE", "MISSING_LITERATURE_CLAIM_ID")
    if action not in LITERATURE_ACTIONS:
        return Preflight(False, "LIT_GATE", f"BAD_LITERATURE_ACTION:{action or 'EMPTY'}")
    ledger, errors = load_literature_ledger(root)
    if errors:
        return Preflight(False, "LIT_GATE", "LEDGER_INVALID:" + errors[0])
    rec = ledger.get(claim_id)
    if rec is None:
        return Preflight(False, "LIT_GATE", f"UNKNOWN_CLAIM_ID:{claim_id}")
    status = str(rec.get("literature_status") or "").upper()
    if status == "UNKNOWN":
        if action != "LITERATURE_SCOUT":
            return Preflight(False, "LIT_GATE", f"UNKNOWN_SCOUT_ONLY:{claim_id}")
        allowed = literature_scout_admission_ids(conn, claim_id)
        if str(row["task_id"] or "") not in allowed:
            return Preflight(
                False,
                "LIT_SCOUT_LIMIT",
                f"{claim_id}:STABLE_ADMISSION_MAX={literature_unknown_scout_limit(root)}",
            )
        return None
    if status in {"EXACT_KNOWN", "COROLLARY_OF_KNOWN"}:
        if action not in KNOWN_ONLY_ACTIONS:
            return Preflight(False, "LIT_KNOWN_REDIRECT", f"{claim_id}:{status}")
        return None
    if action == "LITERATURE_SCOUT":
        return Preflight(False, "LIT_GATE", f"SCOUT_OBSOLETE:{claim_id}:{status}")
    if action == "DIFFERENCE_EXPLORATION" and not str(
        rec.get("difference_statement") or ""
    ).strip():
        return Preflight(False, "LIT_GATE", f"MISSING_DIFFERENCE:{claim_id}")
    if action not in (KNOWN_ONLY_ACTIONS | {"DIFFERENCE_EXPLORATION"}):
        return Preflight(False, "LIT_GATE", f"ACTION_NOT_ALLOWED:{claim_id}:{action}")
    return None

@program_snapshot_read
def cmd_literature_gate(args: argparse.Namespace) -> int:
    """Read-only ledger/task audit for the pre-exploration Literature Gate."""
    root = Path(args.root)
    ledger, errors = load_literature_ledger(root)
    counts: dict[str, int] = {}
    novelty_counts: dict[str, int] = {}
    for rec in ledger.values():
        status = str(rec.get("literature_status") or "UNKNOWN")
        counts[status] = counts.get(status, 0) + 1
        novelty = str(rec.get("novelty_status") or "NOT_ASSESSED")
        novelty_counts[novelty] = novelty_counts.get(novelty, 0) + 1
    emit(f"LIT_GATE_ENABLED={'TRUE' if literature_gate_enabled(root) else 'FALSE'}")
    emit(f"LITERATURE_LEDGER={root / LITERATURE_LEDGER_REL}")
    emit(f"LITERATURE_LEDGER_ROWS={len(ledger)}")
    emit(f"LITERATURE_LEDGER_ERRORS={len(errors)}")
    for status in sorted(LITERATURE_STATUSES):
        emit(f"LIT_STATUS_{status}={counts.get(status, 0)}")
    for status in sorted(LITERATURE_NOVELTY_STATUSES):
        emit(f"LIT_NOVELTY_{status}={novelty_counts.get(status, 0)}")
    for item in errors[:20]:
        emit(f"LITERATURE_ERROR={item}")
    stop_rows, stop_errors = load_literature_stop_registry(root)
    emit(f"LITERATURE_STOP_ROWS={len(stop_rows)}")
    emit(f"LITERATURE_STOP_ERRORS={len(stop_errors)}")
    for item in stop_errors[:20]:
        emit(f"LITERATURE_STOP_ERROR={item}")
    db_path = Path(args.db)
    if not db_path.is_file():
        emit(f"LIT_GATE_DB_MISSING={db_path}")
        return 1 if literature_gate_enabled(root) else 0
    conn = connect_read_only(db_path)
    audit_fail = bool(errors or stop_errors)
    try:
        jsonl_path = Path(args.jsonl)
        jsonl_tasks = {
            str(rec.get("task_id") or ""): rec
            for rec in read_jsonl_records(jsonl_path)
            if str(rec.get("task_id") or "")
        }
        db_tasks = {
            str(row["task_id"]): row
            for row in conn.execute(
                "SELECT task_id, literature_claim_id, literature_action FROM tasks"
            )
        }
        drift: list[str] = []
        for task_id in sorted(jsonl_tasks):
            jrec = jsonl_tasks.get(task_id)
            drow = db_tasks.get(task_id)
            if drow is None:
                drift.append(task_id)
                continue
            jclaim = str(jrec.get("literature_claim_id") or "").strip()
            jaction = str(jrec.get("literature_action") or "").strip().upper()
            if jclaim != str(drow["literature_claim_id"] or "").strip() or jaction != str(
                drow["literature_action"] or ""
            ).strip().upper():
                drift.append(task_id)
        runtime_extra = sorted(set(db_tasks) - set(jsonl_tasks))
        emit(f"LIT_GATE_SYNC_DRIFT_N={len(drift)}")
        emit(f"LIT_GATE_RUNTIME_EXTRA_N={len(runtime_extra)}")
        if drift:
            audit_fail = True
            for task_id in drift[:20]:
                emit(f"LIT_GATE_SYNC_DRIFT={task_id}")
        scout_unadmitted = literature_scout_unadmitted(conn, root)
        emit(f"LIT_STABLE_SCOUT_ADMISSIONS={conn.execute('SELECT COUNT(*) AS n FROM literature_scout_admissions').fetchone()['n']}")
        emit(f"LIT_SCOUT_UNADMITTED_N={len(scout_unadmitted)}")
        parked_unadmitted = literature_scout_unadmitted(conn, root, parked_only=True)
        emit(f"LIT_SCOUT_PARKED_UNADMITTED_N={len(parked_unadmitted)}")
        for claim_id, task_id in parked_unadmitted[:20]:
            emit(f"LIT_SCOUT_PARKED_WARNING={claim_id}:{task_id}")
        if scout_unadmitted:
            audit_fail = True
            for claim_id, task_id in scout_unadmitted[:20]:
                emit(f"LIT_SCOUT_UNADMITTED={claim_id}:{task_id}")
        blocked: list[tuple[str, str]] = []
        for row in conn.execute("SELECT * FROM tasks WHERE state='READY' ORDER BY priority, task_id"):
            pf = literature_gate_preflight(conn, row, root)
            if pf is not None:
                blocked.append((str(row["task_id"]), str(pf.reason or pf.code)))
        emit(f"LIT_GATE_BLOCKED_READY={len(blocked)}")
        if blocked:
            audit_fail = True
        for task_id, reason in blocked[:30]:
            emit(f"LIT_BLOCKED={task_id}:{reason}")
    except sqlite3.Error as exc:
        emit(f"LIT_GATE_DB_ERROR={type(exc).__name__}:{exc}")
        audit_fail = True
    finally:
        conn.close()
    return 1 if audit_fail and literature_gate_enabled(root) else 0
