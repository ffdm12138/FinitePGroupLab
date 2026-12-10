"""Actual task scope contracts shared by Main, workers and the native runner.

Pure card shape selection is separate from current admission, lease and GO
authority. The one SQLite accessor is read-only and returns the actual task's
explicit command recipe; no caller-supplied authorization flag is accepted.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

import owned_job_fault_contract as faults
import certification_task_contract as certification_tasks
import build_input_manifest as inputs
import leaf_command_profile as commands
from core import norm_path, parse_path_list
from store import connect_read_only

PERF_PLAN = "docs/exec-plans/active/2026-11-22-performance-first-p02-paper-reproducibility.md"

def _value(row: Any, name: str) -> str:
    try:
        return str(row[name] or "").strip()
    except (KeyError, IndexError, TypeError):
        return ""

def _writes(row: Any) -> list[str]:
    try:
        values = row["write_set"]
        if isinstance(values, str):
            values = json.loads(values)
    except (KeyError, IndexError, TypeError, ValueError):
        return []
    return values if isinstance(values, list) and all(isinstance(v, str) for v in values) else []

PROBE_TASK = re.compile(r"TASK-FRONTIER-[0-9]{8}-R122-P02-R123-B1-IMPORT-[A-Z0-9]+(?:-[A-Z0-9]+)*")

PROBE_FILE = re.compile(r"work/session/[A-Za-z0-9_-]+/(?:[A-Za-z0-9_-]+/){1,2}observe_import_regions[.]lean")

PROBE_ROUTE = "R123_IMPORT_REGIONS_V1:"

def import_probe_task(task_id):
    return PROBE_TASK.fullmatch(task_id) is not None

def import_probe_card(row):
    path = _value(row, "target")
    route = _value(row, "route_key")
    if not (import_probe_task(_value(row, "task_id")) and PROBE_FILE.fullmatch(path)
            and all(part.lower() != "main" for part in path.split("/")[3:-1])
            and _value(row, "build_class") == "B1" and _value(row, "lane") == "verification"
            and _value(row, "task_class") == "INTEGRATION" and _value(row, "value_ref") == PERF_PLAN
            and re.fullmatch(PROBE_ROUTE + "[0-9a-f]{64}", route)):
        return False
    parent = path.rsplit("/", 1)[0] + "/"
    return (_value(row, "expected_artifact") == parent + "result.json"
            and len(_writes(row)) == 2 and set(_writes(row)) == {parent, "work/resume/" + _value(row, "task_id") + ".md"})

NATIVE_ENGINEERING_TASK = re.compile(
    r"TASK-FRONTIER-[0-9]{8}-R122-P02-R133-NATIVE-ENGINEERING-[A-Z0-9]+(?:-[A-Z0-9]+)*")

NATIVE_ENGINEERING_FILE = re.compile(
    r"(work/session/[A-Za-z0-9_-]+/(?:[A-Za-z0-9_-]+/){1,2})native_engineering_leaf[.]lean")

NATIVE_ENGINEERING_CASE = "PREACK_OWNER_RELEASE_V1"

NATIVE_ENGINEERING_SOURCE = (
    b"-- Native engineering lifecycle fixture. No mathematical acceptance.\n"
    b"example : True := True.intro\n")

NATIVE_ENGINEERING_SOURCE_SHA = hashlib.sha256(NATIVE_ENGINEERING_SOURCE).hexdigest()

NATIVE_ENGINEERING_ROUTE = "R133_NATIVE_ENGINEERING_SLICE_V1:" + NATIVE_ENGINEERING_CASE + ":"

def native_engineering_task(task_id):
    return isinstance(task_id, str) and NATIVE_ENGINEERING_TASK.fullmatch(task_id) is not None

def native_engineering_target(target):
    # Reserve the basename even for malformed/out-of-scope paths. Such a target
    # must not fall through to the generic read_set/write_set directory rule.
    return (isinstance(target, str)
            and target.replace("\\", "/").rsplit("/", 1)[-1].casefold() in {"native_engineering_leaf.lean", faults.BASENAME})

def native_engineering_card(row):
    """Pure exact card shape; dispatch also verifies source and committed card."""
    try:
        card = json.loads(row["jsonl_raw"]) if "jsonl_raw" in row.keys() else row
        tid, target = _value(row, "task_id"), _value(row, "target")
        fault_case = faults.case_from_route(_value(row, "route_key"))
        match = (faults.FILE if fault_case else NATIVE_ENGINEERING_FILE).fullmatch(target)
        if not (isinstance(card, dict) and native_engineering_task(tid) and match
                and all(part.lower() != "main" for part in match[1].split("/")[3:] if part)
                and _value(row, "lane") == "verification" and _value(row, "task_class") == "INTEGRATION"
                and _value(row, "build_class") == "B1" and _value(row, "value_ref") == PERF_PLAN
                and (fault_case is not None or _value(row, "route_key") == NATIVE_ENGINEERING_ROUTE + NATIVE_ENGINEERING_SOURCE_SHA)
                and card.get("requires_proof_route") is False
                and card.get("promotion_candidate", "NO") == "NO"
                and not card.get("semantic_override_reason")
                and card.get("owner_role") == "CHILD_WORKER"
                and _value(row, "expected_artifact") == match[1] + "result.json"):
            return False
        writes = _writes(row)
        return (len(writes) == 2 and set(writes) == {match[1], "work/resume/" + tid + ".md"}
                and isinstance(card.get("read_set"), list) and PERF_PLAN in card["read_set"])
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        return False

def native_engineering_build_scope(row, target, kind):
    return (native_engineering_card(row) and kind == "LEAN_FILE"
            and target == _value(row, "target"))

SCIENCE_TASK = re.compile(r"TASK-FRONTIER-[0-9]{8}-R122-P02-R128-(RESEARCH|LEAN-LEAF)-([A-Z0-9]+(?:-[A-Z0-9]+)*)")

SCIENCE_LEAF = re.compile(r"FinitePGroups/FrontierR4/[A-Za-z][A-Za-z0-9_]*\.lean")

def science_build_scope(row, target, kind):
    """A research card has no native authority. A leaf grants exactly one source."""
    match = SCIENCE_TASK.fullmatch(_value(row, "task_id"))
    if not match or match[1] != "LEAN-LEAF":
        return False
    leaf = _value(row, "target")
    if SCIENCE_LEAF.fullmatch(leaf) is None:
        return False
    if kind == "LAKE_MODULE":
        return _value(row, "build_class") == "B2" and target == leaf[:-5].replace("/", ".")
    native_class = {"LEAN_FILE": "B1", "LEAN_FRESH_ARTIFACT": "B2"}.get(kind)
    return native_class is not None and _value(row, "build_class") == native_class and target == leaf

RECIPE = commands.SCHEMA

class CertificationScopeError(ValueError):
    pass

def _scope_need(condition, reason):
    if not condition:
        raise CertificationScopeError("R14_EXPLICIT_SCOPE:" + reason)

def selected_recipe(card):
    """Select from an already authenticated card; return no authority claim."""
    _scope_need(type(card) is dict, "TASK_CARD_REQUIRED")
    if not certification_tasks.is_task_id(card.get("task_id")):
        return None
    parsed = certification_tasks.parse_task(card)
    if parsed["kind"] != "LEAF":
        return None
    return (commands.RECOMPILE_SCHEMA
            if parsed["input_binding"]["schema"] == inputs.RECOMPILE_TASK_SCHEMA else RECIPE)

def task_context(row):
    """Project a caller-authenticated task row; this does not authenticate it."""
    if row is None or not certification_tasks.is_task_id(row["task_id"]):
        return {}
    card = json.loads(row["jsonl_raw"])
    _scope_need(type(card) is dict and card.get("task_id") == row["task_id"], "TASK_ROW_BINDING")
    recipe = selected_recipe(card)
    return {} if recipe is None else {"card": card, "recipe": recipe}

def current_task_context(root, task_id, conn=None):
    """Read the actual task; shape selection grants no lease or native authority."""
    if not certification_tasks.is_task_id(task_id):
        return {}
    if conn is None:
        with closing(connect_read_only(Path(root) / ".coord/state.sqlite")) as current:
            return current_task_context(root, task_id, current)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    except sqlite3.Error as exc:
        raise CertificationScopeError("R14_EXPLICIT_SCOPE:TASK_ROW_UNAVAILABLE") from exc
    if task is None:
        raise CertificationScopeError("R14_EXPLICIT_SCOPE:TASK_MISSING")
    return task_context(task)

def task_scope_allows_build(row: sqlite3.Row, validated_target: str, build_kind: str) -> bool:
    """Check the intent against the task's declared write/target scope."""
    task_id = _value(row, "task_id")
    if certification_tasks.is_task_id(task_id):
        try:
            return certification_tasks.build_scope(json.loads(row["jsonl_raw"]), validated_target, build_kind)
        except (ValueError, TypeError, KeyError):
            return False
    if (native_engineering_task(task_id)
            or native_engineering_target(validated_target)):
        return native_engineering_build_scope(row, validated_target, build_kind)
    if SCIENCE_TASK.fullmatch(task_id):
        return science_build_scope(row, validated_target, build_kind)
    if import_probe_task(task_id) or PROBE_FILE.fullmatch(validated_target):
        return (import_probe_card(row) and build_kind == "LEAN_FILE"
                and validated_target == row["target"])
    scopes = parse_path_list(row["write_set"])
    scopes.extend(parse_path_list(row["read_set"]))
    if not scopes:
        declared = norm_path(str(row["target"] or ""))
        scopes = [declared] if declared else []
    kind = str(build_kind or "").upper()
    if kind in {"LAKE_PROJECT_CHECK", "REQUEST_PROJECT_VALIDATION"}:
        return bool(scopes)
    if kind == "LAKE_MODULE":
        # Main validates the module against the project tree first.  Compare
        # its canonical source path against the task's path-based write_set so
        # a declarative module intent cannot escape the same scope gate.
        target = norm_path(str(validated_target).replace(".", "/") + ".lean")
    else:
        target = norm_path(validated_target)
    for scope in scopes:
        clean = norm_path(scope).rstrip("/")
        if clean.endswith("/**"):
            clean = clean[:-3].rstrip("/")
        if target == clean or target.startswith(clean + "/"):
            return True
    return False
