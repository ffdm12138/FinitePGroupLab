"""Versioned literature scope and bounded task specifications.

This is not a second scheduler or proof registry. Runtime belongs to the existing
Main task/lease database; mathematical acceptance belongs to basis certificates.
All reads fail closed. Admission uses the existing transaction journal.
"""
from __future__ import annotations

from build_reuse import (file_imports_oleans_ready, qualified_build_pass,
                         strict_reusable_module_build)

import argparse
from contextvars import ContextVar
from functools import wraps
import hashlib
import json
import re
import sqlite3
from pathlib import Path, PurePosixPath
from typing import Any

PROGRAM_PATH = "docs/registry/reproduction_program.json"
SCHEMA = "FINITE_P_GROUP_REPRODUCTION_PROGRAM_V1"
PROGRAM_ID = "FINITE_P_GROUP_LITERATURE"
FROZEN_SCOPES = {"LIT-FOLLOWUP-v1": ("LF00", "LF01", "LF02", "LF03")}
KINDS = {"ENVIRONMENT", "SOURCE", "STATEMENT", "BLUEPRINT", "API_MAP", "PROOF", "KERNEL", "SEMANTIC", "EXPORT", "INTEGRATION"}
TIERS = {"ACTIVE", "NEXT", "SOURCE_INTAKE", "WATCH"}
STAGES = {"SEARCH_LEAD", "SOURCE_FOUND", "STATEMENT_VERIFIED", "HYPOTHESES_MAPPED"}
ID_RE = re.compile(r"[A-Z0-9][A-Z0-9_.:-]*\Z")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")


_READ_SESSION: ContextVar[dict | None] = ContextVar("program_read_session", default=None)


def program_snapshot_read(function):
    """Deduplicate full DAG checks inside one bounded operation, never across calls.

    Every load still hashes actual manifest/goal bytes. Claim paths are checked
    separately, so changing a symlink cannot inherit a cached filesystem verdict.
    This cache contains specifications, never proof acceptances or runtime state.
    """
    @wraps(function)
    def wrapper(*args, **kwargs):
        if _READ_SESSION.get() is not None:
            return function(*args, **kwargs)
        token = _READ_SESSION.set({})
        try:
            return function(*args, **kwargs)
        finally:
            _READ_SESSION.reset(token)
    return wrapper


class ProgramError(ValueError):
    """Missing, ambiguous or unsafe program metadata is never success."""


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def require(ok: bool, code: str) -> None:
    if not ok:
        raise ProgramError(code)


def relative_path(root: Path, text: str, *, exists: bool = False) -> Path:
    require(isinstance(text, str) and bool(text) and "\\" not in text and ":" not in text,
            f"BAD_PATH:{text!r}")
    pure = PurePosixPath(text)
    require(not pure.is_absolute() and ".." not in pure.parts, f"PATH_ESCAPE:{text}")
    path = (root / text).resolve()
    require(path.is_relative_to(root.resolve()), f"PATH_ESCAPE:{text}")
    if exists:
        require(path.is_file(), f"MISSING_FILE:{text}")
    return path


def read_json(root: Path, text: str) -> Any:
    try:
        return json.loads(relative_path(root, text, exists=True).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProgramError(f"BAD_JSON:{text}:{exc}") from exc


def text_field(row: dict[str, Any], name: str) -> str:
    value = row.get(name)
    require(isinstance(value, str) and bool(value.strip()), f"MISSING_FIELD:{name}")
    return value


def string_list(value: Any, label: str, *, nonempty: bool = False) -> list[str]:
    require(isinstance(value, list) and all(isinstance(x, str) and x for x in value), f"BAD_LIST:{label}")
    require(len(value) == len(set(value)), f"DUPLICATE:{label}")
    require(not nonempty or bool(value), f"EMPTY:{label}")
    return value


def target_contract(target: dict[str, Any]) -> dict[str, Any]:
    """Semantic identity, independent of task counts and presentation metadata."""
    return {k: target.get(k) for k in ("target_id", "claim_id", "statement", "parameter_domain",
            "source_url", "source_version", "theorem_locator", "statement_track")}


def validate_manifest(value: Any, root: Path) -> dict[str, Any]:
    require(isinstance(value, dict) and value.get("schema") == SCHEMA, "PROGRAM_SCHEMA")
    require(value.get("program_id") == PROGRAM_ID, "PROGRAM_ID")
    scope = text_field(value, "active_scope")
    scopes = value.get("scopes")
    require(isinstance(scopes, dict) and scope in scopes, "ACTIVE_SCOPE_MISSING")
    targets = value.get("targets")
    require(isinstance(targets, list) and bool(targets), "EMPTY_TARGETS")
    by_id: dict[str, Any] = {}
    claims: set[str] = set()
    for target in targets:
        require(isinstance(target, dict), "TARGET_NOT_OBJECT")
        tid = text_field(target, "target_id")
        require(bool(ID_RE.fullmatch(tid)) and tid not in by_id, f"BAD_OR_DUPLICATE_TARGET:{tid}")
        claim = text_field(target, "claim_id")
        require(claim not in claims, f"DUPLICATE_CLAIM_BINDING:{claim}")
        claims.add(claim)
        for key in ("title", "statement", "parameter_domain", "source_url", "source_version",
                    "theorem_locator", "statement_track", "first_unpaid_obligation"):
            text_field(target, key)
        require(target["source_url"].startswith("https://"), f"PRIMARY_SOURCE_URL_REQUIRED:{tid}")
        require(target.get("tier") in TIERS, f"TARGET_TIER:{tid}")
        require(target.get("source_stage") in STAGES, f"SOURCE_STAGE:{tid}")
        require(target.get("statement_track") in {"SOURCE_LITERAL", "APPLICATION_DOMAIN", "SOURCE_INTAKE"}, f"TARGET_TRACK:{tid}")
        require(target.get("publication_status") in {"PUBLISHED", "PREPRINT", "SOURCE_UNRESOLVED"}, f"PUBLICATION_STATUS:{tid}")
        string_list(target.get("dependencies", []), f"target_dependencies:{tid}")
        by_id[tid] = target
    for name, ids in scopes.items():
        require(name in FROZEN_SCOPES, f"UNAUTHORIZED_SCOPE_VERSION:{name}")
        ids = string_list(ids, f"scope:{name}", nonempty=True)
        require(tuple(sorted(ids)) == tuple(sorted(FROZEN_SCOPES[name])), f"FROZEN_SCOPE_CHANGED:{name}")
        for tid in ids:
            require(tid in by_id, f"SCOPE_TARGET_MISSING:{tid}")
            require(by_id[tid]["tier"] == "ACTIVE" and by_id[tid]["source_stage"] in {"STATEMENT_VERIFIED", "HYPOTHESES_MAPPED"}, f"UNQUALIFIED_REQUIRED_TARGET:{tid}")
    tasks = value.get("tasks")
    require(isinstance(tasks, list) and bool(tasks), "EMPTY_TASK_GRAPH")
    seen: dict[str, Any] = {}
    for task in tasks:
        require(isinstance(task, dict), "TASK_NOT_OBJECT")
        task_id = text_field(task, "task_id")
        require(bool(ID_RE.fullmatch(task_id)) and task_id.startswith("TASK-LF-") and task_id not in seen, f"BAD_OR_DUPLICATE_TASK:{task_id}")
        require(task.get("kind") in KINDS, f"TASK_KIND:{task_id}")
        target_id = task.get("target_id")
        require(target_id == "INFRA" or target_id in by_id, f"UNKNOWN_TASK_TARGET:{task_id}")
        for key in ("phase", "work_package", "objective", "deliverable", "acceptance_condition",
                    "negative_check", "on_failure", "next_action", "worker_profile"):
            text_field(task, key)
        require(task.get("scope_id") in scopes, f"TASK_SCOPE:{task_id}")
        for key in ("read_set", "write_set", "depends_on", "validation_steps"):
            items = string_list(task.get(key), f"{task_id}:{key}", nonempty=key != "depends_on")
            if key in {"read_set", "write_set"}:
                for item in items:
                    relative_path(root, item)
        require(isinstance(task.get("priority"), int) and 1 <= task["priority"] <= 100, f"TASK_PRIORITY:{task_id}")
        require(task.get("admission") in {"ENABLED", "PLANNED"}, f"TASK_ADMISSION:{task_id}")
        if target_id != "INFRA" and task["kind"] in {"PROOF", "KERNEL"}:
            require(by_id[target_id]["source_stage"] in {"STATEMENT_VERIFIED", "HYPOTHESES_MAPPED"}
                    and by_id[target_id]["statement_track"] != "SOURCE_INTAKE", f"UNVERIFIED_SOURCE_PROOF:{task_id}")
        require(task.get("kind") not in {"PROOF", "KERNEL"} or bool(task.get("specification_task")), f"PROOF_SPEC_REQUIRED:{task_id}")
        if target_id != "INFRA" and by_id[target_id]["tier"] in {"WATCH", "SOURCE_INTAKE"}:
            require(task["kind"] in {"SOURCE", "STATEMENT", "BLUEPRINT", "API_MAP"}, f"UNVERIFIED_PROOF_DISPATCH:{task_id}")
        require(all(p.startswith("work/") or p.startswith("FinitePGroups/") for p in task["write_set"]), f"WORKER_SHARED_WRITE:{task_id}")
        seen[task_id] = task
    visiting: set[str] = set()
    done: set[str] = set()
    def visit(key: str) -> None:
        require(key in seen, f"UNKNOWN_TASK_DEPENDENCY:{key}")
        require(key not in visiting, f"TASK_CYCLE:{key}")
        if key in done:
            return
        visiting.add(key)
        for dep in seen[key]["depends_on"]:
            visit(dep)
        spec = seen[key].get("specification_task")
        if spec:
            require(spec in seen and seen[spec]["kind"] == "STATEMENT", f"BAD_SPEC_TASK:{key}")
            require(spec in ancestors(key, seen), f"SPEC_NOT_DEPENDENCY:{key}")
        visiting.remove(key)
        done.add(key)
    for key in seen:
        visit(key)
    return value


def ancestors(key: str, tasks: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    pending = list(tasks[key].get("depends_on", []))
    while pending:
        dep = pending.pop()
        if dep in found:
            continue
        found.add(dep)
        if dep in tasks:
            pending.extend(tasks[dep].get("depends_on", []))
    return found


def load_manifest(root: Path) -> dict[str, Any]:
    path = relative_path(root, PROGRAM_PATH, exists=True)
    raw = path.read_bytes()
    goal = root / "campaign/CURRENT_GOAL.md"
    goal_bytes = goal.read_bytes() if goal.is_file() else b""
    key = (str(root.resolve()), hashlib.sha256(raw).digest(), hashlib.sha256(goal_bytes).digest())
    cache = _READ_SESSION.get()
    if cache is not None and key in cache:
        return cache[key]
    try:
        manifest = validate_manifest(json.loads(raw.decode("utf-8-sig")), root)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProgramError("PROGRAM_JSON:" + str(exc)) from exc
    if active_program(root):
        text = goal_bytes.decode("utf-8")
        require(bool(re.search(r"(?m)^Goal:\s*\*{0,2}LITERATURE_REPRODUCTION\*{0,2}\s*$", text)), "GOAL_MODE_MALFORMED")
        match = re.search(r"(?m)^Scope version:\s*\*{0,2}([A-Za-z0-9_.-]+)\*{0,2}\s*$", text)
        require(match is not None and match[1] == manifest["active_scope"], "GOAL_SCOPE_MISMATCH")
    if cache is not None:
        cache.clear()
        cache[key] = manifest
    return manifest


def active_program(root: Path) -> bool:
    goal = root / "campaign/CURRENT_GOAL.md"
    if not goal.is_file():
        return False
    text = goal.read_text(encoding="utf-8")
    # A malformed literature goal must fail closed in the program loader,
    # not silently send work back to the thesis planner.
    return bool(re.search(r"(?m)^Goal:.*LITERATURE_REPRODUCTION", text))


def runtime_tasks(root: Path, db: Path | None = None) -> dict[str, dict[str, Any]]:
    path = db or root / ".coord/state.sqlite"
    if not path.is_file():
        return {}
    try:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3) as conn:
            conn.row_factory = sqlite3.Row
            return {r["task_id"]: dict(r) for r in conn.execute("SELECT * FROM tasks WHERE task_id LIKE 'TASK-LF-%'")}
    except sqlite3.Error as exc:
        raise ProgramError(f"RUNTIME_UNAVAILABLE:{exc}") from exc


def task_record(manifest: dict[str, Any], task: dict[str, Any]) -> dict[str, Any]:
    targets = {t["target_id"]: t for t in manifest["targets"]}
    target = targets.get(task["target_id"])
    kind = task["kind"]
    record = {
        "task_id": task["task_id"], "parent_id": "", "lane": "process" if target is None else "source" if kind in {"SOURCE", "STATEMENT", "BLUEPRINT", "API_MAP"} else "math" if kind == "PROOF" else "xcheck",
        "task_class": "ARCHITECTURE" if target is None else "SOURCE" if kind in {"SOURCE", "STATEMENT", "BLUEPRINT", "API_MAP"} else "PROOF" if kind == "PROOF" else "VALIDATION",
        "target": task["objective"], "state": "READY", "priority": task["priority"],
        "route_key": "program:" + task["task_id"], "depends_on": task["depends_on"],
        "build_depends_on": [], "blocker": "", "read_set": task["read_set"], "write_set": task["write_set"],
        "deliverable": task["deliverable"], "acceptance_condition": task["acceptance_condition"],
        "owner_run_id": "", "claimed_at": "", "promotion_candidate": "NO",
        "next_on_success": task["next_action"], "next_on_failure": task["on_failure"],
        "build_class": "B1" if kind in {"PROOF", "KERNEL"} else "B0", "dispatch_value": "HIGH",
        "novelty_key": "program:" + task["task_id"], "downstream_bearing": task["work_package"],
        "route_id": "PROGRAM:" + task["target_id"], "hypothesis_slice": target["parameter_domain"] if target else "Current engineering state only; no mathematical completion",
        "expected_artifact": result_path(task["task_id"]), "requires_proof_route": False,
        "program_id": PROGRAM_ID, "program_scope": task["scope_id"], "program_target_id": task["target_id"],
        "program_task_sha256": digest(task), "program_kind": kind,
        "program_route_note": "Program membership and pinned target contract are checked by program preflight; existing thesis proof-route registry is not reused for unrelated papers.",
    }
    if target:
        record["literature_claim_id"] = target["claim_id"]
        record["literature_action"] = "LITERATURE_SCOUT" if target["source_stage"] == "SEARCH_LEAD" else "SOURCE_INTAKE" if kind == "SOURCE" else "PARAMETER_TRANSLATION" if kind in {"STATEMENT", "API_MAP"} else "PROOF_EXTRACTION" if kind == "BLUEPRINT" else "FORMALIZE" if kind == "PROOF" else "LITERATURE_XCHECK"
    return record


def result_path(task_id: str) -> str:
    require(bool(ID_RE.fullmatch(task_id)), "BAD_TASK_ID")
    return f"work/program-results/{task_id}.json"


def preflight_program_task(root: Path, row: Any, *, check_specification: bool = True, manifest_override: dict | None = None) -> str:
    try:
        raw = row.get("jsonl_raw", "") if isinstance(row, dict) else row["jsonl_raw"]
        record = json.loads(raw) if isinstance(raw, str) and raw else raw if isinstance(raw, dict) else {}
        row_id = record.get("task_id", "")
        if not row_id:
            try:
                row_id = row["task_id"]
            except (KeyError, IndexError, TypeError):
                row_id = ""
        if record.get("program_id") != PROGRAM_ID:
            require(not str(row_id).startswith("TASK-LF-"), "PROGRAM_ID_REQUIRED")
            return ""
        require(active_program(root), "PROGRAM_GOAL_NOT_ACTIVE")
        if isinstance(row, dict) and row.get("task_id"):
            require(row["task_id"] == record.get("task_id"), "PROGRAM_TASK_ID_MISMATCH")
        manifest = load_manifest(root) if manifest_override is None else manifest_override
        spec = next((t for t in manifest["tasks"] if t["task_id"] == record["task_id"]), None)
        require(spec is not None, "TASK_REMOVED_FROM_PROGRAM")
        require(spec["admission"] == "ENABLED", "PROGRAM_TASK_NOT_ENABLED")
        require(record.get("program_task_sha256") == digest(spec), "PROGRAM_TASK_SPEC_STALE")
        if check_specification and spec["kind"] in {"PROOF", "KERNEL"}:
            statement_specification(root, manifest, spec)
        for item in spec["read_set"] + spec["write_set"]:
            relative_path(root, item)
        expected = task_record(manifest, spec)
        for key in ("target", "read_set", "write_set", "depends_on", "literature_claim_id", "literature_action", "program_target_id", "program_kind", "expected_artifact"):
            require(record.get(key) == expected.get(key), f"PROGRAM_TASK_DRIFT:{key}")
        return ""
    except (ProgramError, ValueError, TypeError, KeyError, IndexError) as exc:
        return str(exc)


@program_snapshot_read
def program_plan(root: Path, *, db: Path | None = None) -> dict[str, Any]:
    manifest = load_manifest(root)
    runtime = runtime_tasks(root, db)
    cards: list[dict[str, Any]] = []
    for spec in sorted(manifest["tasks"], key=lambda t: (t["priority"], t["task_id"])):
        state = runtime.get(spec["task_id"], {}).get("state", "NOT_ADMITTED")
        if state == "DONE":
            continue
        pending = [dep for dep in spec["depends_on"] if runtime.get(dep, {}).get("state") != "DONE"]
        reason = "DEPENDENCIES:" + ",".join(pending) if pending else ""
        if spec["admission"] != "ENABLED":
            reason = "PLANNED_ONLY"
        if state in {"PARKED", "FROZEN", "DEAD", "BLOCKED", "STALE"}:
            reason = f"RUNTIME_{state}:" + str(runtime[spec["task_id"]].get("blocker", ""))
        if state in {"RUNNING", "CLAIMED", "WAIT_REVIEW", "WAIT_PROMOTION", "WAIT_XCHECK"}:
            reason = f"OWNED_{state}"
        if state == "READY" and not reason:
            row = runtime[spec["task_id"]]
            reason = preflight_program_task(root, row)
        cards.append({"id": spec["task_id"], "target_id": spec["target_id"], "phase": spec["phase"],
                      "kind": spec["kind"], "status": state, "actionable": not reason,
                      "dispatchable": False, "claim_checked": False, "priority": spec["priority"],
                      "residual_obligation": spec["objective"], "reason": reason,
                      "suggested_action": "coord.py program packet " + spec["task_id"] if state != "NOT_ADMITTED" else "coord.py program admit --task " + spec["task_id"] + " --apply"})
    executable = [c for c in cards if c["actionable"]]
    return {"schema": "PROGRAM_PLAN_V1", "scope": manifest["active_scope"], "program_sha256": digest(manifest),
            "selected": executable[0] if executable else None, "current_executable_frontier": executable,
            "non_executable_frontier": [c for c in cards if not c["actionable"]],
            "note": "Actionable NOT_ADMITTED means Main can admit a specification, not that a worker is running."}


def planner_projection(root: Path, *, plan: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        plan = program_plan(root) if plan is None else plan
        top = plan["selected"] or {}
        recovery = plan.get("certification_recovery", {})
        obligations = recovery.get("obligations", [])
        recovery_only = not top and bool(obligations)
        residual = "Current acceptance unresolved for " + ",".join(r["target_id"] for r in obligations)
        return {"mode": "EXPLICIT", "selected_frontier": top.get("id", ""), "score": None,
                "why": "ACTIVE_VERSIONED_PROGRAM", "frontier_actionable": top.get("actionable", False),
                "residual_obligation": residual if recovery_only else top.get("residual_obligation", ""),
                "actionability_reason": recovery["status"] if recovery_only else top.get("status", "NO_PROGRAM_FRONTIER"),
                "alternatives": [c["id"] for c in plan["current_executable_frontier"][1:5]],
                "channels": ["source", "bounded_proof", "independent_semantic"], "saturated_clusters": [],
                "forbid_further_mint": [],
                "next_representation": "main_certification_recovery" if recovery_only else "exact_program_task_packet", "ask_user": "",
                "forbidden": ["unscoped_thesis_fallback", "task_done_as_proof", "unverified_source_as_axiom"],
                "ladder": ["source", "statement", "blueprint", "proof", "kernel", "semantic", "export"],
                "program_scope": plan["scope"], "program_error": "",
                "certification_recovery": recovery}
    except (ProgramError, sqlite3.Error) as exc:
        return {"mode": "EXPLICIT", "selected_frontier": "", "score": None, "why": "PROGRAM_FAIL_CLOSED",
                "frontier_actionable": False, "residual_obligation": str(exc), "actionability_reason": "PROGRAM_ERROR",
                "alternatives": [], "channels": [], "saturated_clusters": [], "forbid_further_mint": [],
                "next_representation": "repair_program_contract", "ask_user": "", "forbidden": ["thesis_fallback"],
                "ladder": [], "program_error": str(exc)}


def task_packet(root: Path, task_id: str) -> dict[str, Any]:
    manifest = load_manifest(root)
    task = next((t for t in manifest["tasks"] if t["task_id"] == task_id), None)
    require(task is not None, f"UNKNOWN_PROGRAM_TASK:{task_id}")
    targets = {t["target_id"]: t for t in manifest["targets"]}
    target_payload = targets.get(task["target_id"])
    if task.get("review_role") == "SOURCE_AUDITOR" and target_payload:
        target_payload = {k: target_payload[k] for k in ("target_id", "source_url", "source_version", "theorem_locator", "publication_status")}
    if task.get("review_role") == "FORMAL_AUDITOR":
        target_payload = None  # no original statement/source interpretation in a formal-only packet
    packet = {"schema": "PROGRAM_TASK_PACKET_V1", "task": task, "task_sha256": digest(task),
            "target": target_payload, "result_path": result_path(task_id),
            "runtime": runtime_tasks(root).get(task_id, {}).get("state", "NOT_ADMITTED"),
            "resume_path": "work/resume/" + task_id + ".md",
            "rules": ["No lease granted by this packet.", "Use existing Main/Worker/Broker lifecycle.",
                      "Do not add assumptions or shrink conclusions to make the proof pass.",
                      "One named obligation per task; no generic whole-project prompt.",
                      "If two genuinely different attempts add no information, return the exact goal, errors and attempted routes for stronger review.",
                      "A model label is not evidence of skill or independence.",
                      "Result schema PROGRAM_TASK_RESULT_V1 requires task_id, run_id, task_sha256, outcome=PASS, evidence=[{path,sha256}], limitations; proof/kernel tasks also require current build_ids.",
                      "STATEMENT results must additionally bind specification={path,sha256}: PROGRAM_STATEMENT_CONTRACT_V1 with target_id, target_contract_sha256 and task_signatures keyed by every dependent PROOF/KERNEL task. Each signature pins modules, declarations, types and source_map. A proposed name is not a proven declaration.",
                      "Independent reviewers must be real and use separate source/formal read scopes; this packet does not create them."]}
    if task["kind"] in {"PROOF", "KERNEL"}:
        try:
            signature = statement_specification(root, manifest, task)
            packet["exact_signature"] = signature
            targets = []
            for module in signature["modules"]:
                if task["kind"] == "PROOF":
                    ready, blockers = file_imports_oleans_ready(root, module)
                    if ready:
                        targets.append({
                            "build_kind": "LEAN_FILE",
                            "target": module.replace(".", "/") + ".lean",
                            "class": "B1",
                            "purpose": "ITERATIVE_PROOF_ONLY",
                            "note": "Requires fresh imported .olean files; final KERNEL card still validates B2.",
                        })
                    else:
                        targets.append({
                            "build_kind": "LAKE_MODULE",
                            "target": module, "class": "B2",
                            "purpose": "MISSING_B1_IMPORT_CACHE",
                            "blocked_fast_path": blockers,
                        })
                else:
                    targets.append({
                        "build_kind": "LAKE_MODULE", "target": module,
                        "class": "B2", "purpose": "FINAL_KERNEL_SCOPE",
                        "note": "Identical current prior B2 success may be REUSED_CURRENT with its real build_id.",
                    })
            packet["broker_targets"] = targets
            packet["reuse_result_contract"] = {
                "when": "BUILD_STATE=REUSED_CURRENT",
                "build_ids": "use the real BUILD_ID returned by Main",
                "build_evidence_mode": "REUSED_CURRENT",
                "warning": "Reused build is not EXECUTED_THIS_RUN; never invent a new job or bypass semantic review.",
            }
        except ProgramError as exc:
            packet["blocking_requirement"] = str(exc)
    return packet


def _hash_bound_json(root: Path, ref: Any) -> dict[str, Any]:
    require(isinstance(ref, dict) and bool(SHA_RE.fullmatch(str(ref.get("sha256", "")))), "BOUND_JSON_REFERENCE")
    path = relative_path(root, ref.get("path", ""), exists=True)
    require(hashlib.sha256(path.read_bytes()).hexdigest() == ref["sha256"], "BOUND_JSON_STALE")
    value = read_json(root, ref["path"])
    require(isinstance(value, dict), "BOUND_JSON_NOT_OBJECT")
    return value


def validate_statement_specification(root: Path, manifest: dict[str, Any], task: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    spec = _hash_bound_json(root, result.get("specification"))
    target = next(t for t in manifest["targets"] if t["target_id"] == task["target_id"])
    require(spec.get("schema") == "PROGRAM_STATEMENT_CONTRACT_V1", "STATEMENT_CONTRACT_SCHEMA")
    require(spec.get("target_id") == target["target_id"] and spec.get("target_contract_sha256") == digest(target_contract(target)), "STATEMENT_TARGET_BINDING")
    goals = spec.get("task_signatures")
    expected = [t["task_id"] for t in manifest["tasks"] if t.get("specification_task") == task["task_id"]]
    require(isinstance(goals, dict) and set(expected) <= set(goals), "STATEMENT_SIGNATURE_COVERAGE")
    for key in expected:
        goal = goals[key]
        require(isinstance(goal, dict), "SIGNATURE_NOT_OBJECT")
        decls = string_list(goal.get("declarations"), "signature_declarations", nonempty=True)
        string_list(goal.get("modules"), "signature_modules", nonempty=True)
        require(isinstance(goal.get("types"), dict) and set(goal["types"]) == set(decls)
                and all(isinstance(x, str) and x.strip() for x in goal["types"].values()), "EXACT_SIGNATURE_TYPES_REQUIRED")
        text_field(goal, "source_map")
    return spec


def statement_specification(root: Path, manifest: dict[str, Any], task: dict[str, Any]) -> dict[str, Any]:
    parent_id = task.get("specification_task")
    parent = next((t for t in manifest["tasks"] if t["task_id"] == parent_id), None)
    require(parent is not None, "SPECIFICATION_TASK_MISSING")
    result = read_json(root, result_path(parent_id))
    require(result.get("schema") == "PROGRAM_TASK_RESULT_V1" and result.get("task_id") == parent_id
            and result.get("task_sha256") == digest(parent) and result.get("outcome") == "PASS", "SPECIFICATION_RESULT_STALE")
    spec = validate_statement_specification(root, manifest, parent, result)
    return spec["task_signatures"][task["task_id"]]


def validate_task_finish(root: Path, conn: sqlite3.Connection, row: Any, *, fingerprint=None,
                         terminal_observer=None) -> str:
    """A program task cannot finish merely on an agent's DONE label."""
    try:
        raw = json.loads(row["jsonl_raw"] or "{}")
        if raw.get("program_id") != PROGRAM_ID:
            require(not str(row["task_id"]).startswith("TASK-LF-"), "PROGRAM_ID_REQUIRED")
            return ""
        require(str(row["owner_run_id"] or "") and row["state"] in {"RUNNING", "WAIT_REVIEW", "WAIT_XCHECK", "WAIT_PROMOTION"}, "REAL_ACTIVE_RUN_REQUIRED")
        reason = preflight_program_task(root, row)
        require(not reason, reason)
        value = read_json(root, result_path(row["task_id"]))
        require(isinstance(value, dict) and value.get("schema") == "PROGRAM_TASK_RESULT_V1", "RESULT_SCHEMA")
        require(value.get("task_id") == row["task_id"] and value.get("run_id") == row["owner_run_id"], "RESULT_RUN_BINDING")
        require(value.get("task_sha256") == raw["program_task_sha256"], "RESULT_STALE_SPEC")
        require(value.get("outcome") == "PASS", "RESULT_NOT_PASS")
        require(isinstance(value.get("limitations"), list), "RESULT_LIMITATIONS_REQUIRED")
        evidence = value.get("evidence")
        require(isinstance(evidence, list) and bool(evidence), "RESULT_EVIDENCE_REQUIRED")
        for item in evidence:
            require(isinstance(item, dict) and bool(SHA_RE.fullmatch(str(item.get("sha256", "")))), "RESULT_EVIDENCE_HASH_REQUIRED")
            path = relative_path(root, item.get("path", ""), exists=True)
            require(path.stat().st_size > 0 and hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"], "RESULT_EVIDENCE_STALE")
        manifest = load_manifest(root)
        spec = next(t for t in manifest["tasks"] if t["task_id"] == row["task_id"])
        if raw["program_kind"] == "STATEMENT":
            validate_statement_specification(root, manifest, spec, value)
        if raw["program_kind"] in {"PROOF", "KERNEL"}:
            require(callable(fingerprint), "FINGERPRINT_PROVIDER_REQUIRED")
            signature = statement_specification(root, manifest, spec)
            ids = string_list(value.get("build_ids"), "result_build_ids", nonempty=True)
            declarations = string_list(value.get("lean_declarations"), "result_declarations", nonempty=True)
            require(set(declarations) == set(signature["declarations"]), "RESULT_DECLARATION_SCOPE_MISMATCH")
            covered = set()
            for bid in ids:
                build = conn.execute("SELECT * FROM builds WHERE build_id=?", (bid,)).fetchone()
                require(build is not None and build["state"] == "DONE" and build["exit_code"] == 0, "RESULT_BUILD_NOT_PASS")
                evidence_mode = value.get("build_evidence_mode", "EXECUTED_THIS_RUN")
                require(evidence_mode in {"EXECUTED_THIS_RUN", "REUSED_CURRENT"}, "RESULT_BUILD_MODE")
                if evidence_mode == "EXECUTED_THIS_RUN":
                    require(build["task_id"] == row["task_id"] and build["run_id"] == row["owner_run_id"], "RESULT_BUILD_TASK_MISMATCH")
                else:
                    require(bool(build["task_id"]) and bool(build["run_id"]), "REUSED_BUILD_PROVENANCE_REQUIRED")
                current, current_fp = fingerprint(root, build)
                require(current == build["content_key"], "RESULT_BUILD_STALE")
                if evidence_mode == "EXECUTED_THIS_RUN":
                    require(qualified_build_pass(conn, root, build, current, current_fp,
                                                 terminal_observer=terminal_observer),
                            "RESULT_BUILD_NOT_QUALIFIED")
                if evidence_mode == "REUSED_CURRENT":
                    target_module = str(build["validated_target"] or "")
                    verified = strict_reusable_module_build(
                        conn, root, cls=str(build["class"]),
                        kind=str(build["build_kind"]),
                        argv=["lake", "build", target_module],
                        target=target_module,
                        content_key=current,
                        content_fingerprint=current_fp,
                        source_fingerprint=str(build["source_fingerprint"] or ""),
                        required_build_id=bid,
                        terminal_observer=terminal_observer,
                    )
                    require(verified is not None, "RESULT_REUSED_OUTPUT_NOT_CURRENT")
                target = str(build["validated_target"] or "")
                if target.endswith(".lean"):
                    target = target[:-5].replace("/", ".").replace("\\", ".")
                require(target in signature["modules"], "RESULT_BUILD_TARGET_MISMATCH")
                covered.add(target)
            require(set(signature["modules"]) <= covered, "RESULT_MODULE_COVERAGE_INCOMPLETE")
        return ""
    except (ProgramError, ValueError, TypeError, KeyError, sqlite3.Error, OSError) as exc:
        return str(exc)




def admission_operations(root: Path, task_ids: list[str] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    manifest = load_manifest(root)
    runtime = runtime_tasks(root)
    all_specs = {t["task_id"]: t for t in manifest["tasks"]}
    selected = task_ids if task_ids else [t["task_id"] for t in manifest["tasks"] if t["admission"] == "ENABLED"]
    require(len(selected) == len(set(selected)), "DUPLICATE_ADMISSION_ID")
    existing_plan: dict[str, Any] = {}
    path = root / "docs/dispatch/tasks.jsonl"
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                record = json.loads(line)
                existing_plan[record["task_id"]] = record
    ops, skipped = [], []
    for key in selected:
        require(key in all_specs, f"UNKNOWN_TASK:{key}")
        spec = all_specs[key]
        require(spec["admission"] == "ENABLED", f"TASK_NOT_ENABLED:{key}")
        old = existing_plan.get(key)
        if old is not None or key in runtime:
            require(old is not None and old.get("program_task_sha256") == digest(spec), f"EXISTING_TASK_SPEC_CONFLICT:{key}")
            skipped.append(key)
            continue
        ops.append({"op": "CREATE_FOLLOWUP_TASK", "record": task_record(manifest, spec)})
    return ops, skipped




def completion_boundary(root: Path) -> dict[str, Any]:
    if active_program(root):
        return {"status":"NOT_EVALUATED_BY_SNAPSHOT", "source_of_truth":"tools/coordinator/program_completion.py",
                "command":"coord.py completion-check --scope active", "scope":load_manifest(root)["active_scope"],
                "acceptance_required":"EXACT_CURRENT_MAIN_ACCEPTED_BASE_ASSETS_FOR_EVERY_FROZEN_TARGET",
                "original_thesis_command":"coord.py completion-check --scope thesis"}
    return {"status":"NOT_EVALUATED_BY_SNAPSHOT", "source_of_truth":"tools/coordinator/completion_check.py",
            "command":"coord.py completion-check --scope thesis", "certificate_required":"FULL_LEAN_COMPLETION_CERTIFICATE_V1"}


def validate_program_replacement(root: Path, proposed: dict[str, Any]) -> None:
    validate_manifest(proposed, root)
    path = root / PROGRAM_PATH
    if not path.is_file():
        return
    old = read_json(root, PROGRAM_PATH)
    old_targets = {t["target_id"]: t for t in old["targets"]}
    new_targets = {t["target_id"]: t for t in proposed["targets"]}
    for scope, ids in old["scopes"].items():
        require(scope in proposed["scopes"] and proposed["scopes"][scope] == ids, "EXISTING_SCOPE_CANNOT_DISAPPEAR")
        for tid in ids:
            require(tid in new_targets and target_contract(old_targets[tid]) == target_contract(new_targets[tid]),
                    "FROZEN_TARGET_CONTRACT_CHANGED:" + tid)
