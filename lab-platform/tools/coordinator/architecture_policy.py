"""V5 architecture policy helpers: refill planning, direction selection, policy projection.

Imported by operations, snapshot and tasks. No model spawn. No lake.
"""

from __future__ import annotations

from typing import Iterable
from core import CANDIDATE_SEMANTIC_AUDIT, EXEMPT_MATH_TASK_TYPES, NON_MATH_TASK_TYPES

from program import active_program, planner_projection

import json
import re
from pathlib import Path
from typing import Any, Optional

from core import ARCH_FREEZE_VERSION
from policy import execution_matrix

REPRESENTATION_LADDER = (
    "direct_proof",
    "hypothesis_weakening",
    "counterexample",
    "quotient_linearization",
    "matrix_module",
    "small_p_computational",
    "extension_cohomology",
    "literature_minimal_interface",
    "downstream_backward",
    "exact_gap_parent_lemmas",
)

DIRECTION_FIELDS = ("MODE", "FOCUS", "INTENT", "HINT", "BOUNDARY")

# CURRENT_DIRECTION must never be allowed to change the engine.
DIRECTION_ENGINE_KEYS = frozenset({
    "MAX_ACTIVE_WORKERS",
    "MAX_LEGAL_WORKERS",
    # Legacy spellings remain forbidden in the steering wheel so they cannot
    # silently re-enter the engine after the permanent topology migration.
    "MAX_ACTIVE_SUBAGENTS",
    "MAX_LEGAL_SUBAGENTS",
    "ROOT_RESERVE_SLOTS",
    "SOFT_FILL_CEILING",
    "LAKE_MAX_CAPACITY",
    "LAKE_DEFAULT_CAPACITY",
    "LAKE_EFFECTIVE_CAPACITY",
    "LEAN_BUILD_CAPACITY",
    "TARGET_ACTIVE_WORKERS",
    "TARGET_ACTIVE_SUBAGENTS",
    "PREFERRED_ACTIVE_BAND",
    "TELEMETRY_TARGET_WORKERS",
    "TELEMETRY_TARGET_ACTIVE",
    "TELEMETRY_BAND_LO",
    "TELEMETRY_BAND_HI",
    "REFILL_THRESHOLD",
    "SCOUT_BUDGET_FRACTION",
    "FROZEN_AUTM2_XP_YP",
    "FROZEN_PAIRWISE_311",
    "FROZEN_PAIRWISE_317",
    "SUPPRESS_AUTM2_FIBRE_DISPATCH",
    "WORKER_MAY_TASK_SPAWN",
    "LOW_NEVER_FILL",
    "CORE_STATUS",
    "IN_CORE",
    "ARCHITECTURE_FREEZE",
    "PROMOTION_GATES",
})

ENGINE_ASSIGN_RE = re.compile(
    r"\b(" + "|".join(sorted(DIRECTION_ENGINE_KEYS, key=len, reverse=True)) + r")\s*="
)

SYNTHESIS_CLUSTER_THRESHOLD = 3

_ACTIONABLE_ATTACK_RE = re.compile(
    r"\b(?:align|audit|close|construct|discharge|lift|prove|reconcile|resolve|translate)\b",
    re.IGNORECASE,
)
_EXTERNAL_MARKER_RE = re.compile(
    r"\b(?:BLOCKED_EXTERNAL|EXTERNAL|DO NOT|NO .*VERIFIED|KEEP .*EXTERNAL|REMAIN(?:S)? .*GAP)\b",
    re.IGNORECASE,
)


def compute_refill_counts(
    h: int,
    hm: int,
    *,
    soft: int,
    cap: int,
    thresh: int,
    res_lo: int,
    scout_budget: int,
) -> dict[str, Any]:
    """POST_DISPATCH magazine refill. Generators are 0..SCOUT_BUDGET, never 0–1 quota.

    Research tasks are taken from current HIGH/MEDIUM READY. Generators are
    extra planned FRONTIER_GENERATOR slots, not LOW fillers.
    """
    h = max(0, int(h))
    hm = max(0, int(hm))
    soft = max(0, int(soft))
    cap = max(soft, int(cap))
    thresh = max(0, int(thresh))
    res_lo = max(0, int(res_lo))
    scout_budget = max(0, int(scout_budget))

    if h >= cap:
        action = "HARD_STOP"
        vacancy = 0
    elif h >= soft:
        action = "HIGH_WATER"
        vacancy = 0
    elif h < thresh:
        action = "REFILL_INTERRUPT"
        vacancy = max(0, soft - h)
    else:
        action = "REFILL_CONTINUE"
        vacancy = max(0, soft - h)

    naive_research = min(vacancy, hm)
    naive_post = hm - naive_research
    generation_need = naive_post < res_lo

    if vacancy <= 0:
        research_n = 0
        generator_n = 0
    elif generation_need:
        deficit = res_lo - naive_post
        want_gen = min(scout_budget, max(1, (deficit + 2) // 3))
        would_fill_vacancy = naive_research == vacancy
        can_keep_reservoir = hm >= res_lo
        if would_fill_vacancy and can_keep_reservoir:
            research_n = min(max(0, vacancy - want_gen), hm)
            generator_n = min(want_gen, max(0, vacancy - research_n))
        else:
            research_n = naive_research
            leftover = max(0, vacancy - research_n)
            generator_n = min(scout_budget, leftover)
    else:
        research_n = naive_research
        generator_n = 0

    post_dispatch_ready = hm - research_n
    total_planned = research_n + generator_n
    return {
        "action": action,
        "interrupt": action == "REFILL_INTERRUPT",
        "vacancy": vacancy,
        "research_n": research_n,
        "generator_n": generator_n,
        "generation_need": generation_need,
        "post_dispatch_ready": post_dispatch_ready,
        "total_planned_spawn": total_planned,
        "naive_research": naive_research,
        "naive_post": naive_post,
        "scout_budget": scout_budget,
        "h": h,
        "hm": hm,
        "soft": soft,
        "cap": cap,
        "thresh": thresh,
        "res_lo": res_lo,
    }


def direction_path(root: Path) -> Path:
    return Path(root) / "campaign" / "CURRENT_DIRECTION.md"


def empty_direction() -> dict[str, str]:
    return {k: "" for k in DIRECTION_FIELDS} | {"MODE": "AUTO"}


def parse_direction_text(text: str) -> dict[str, str]:
    out = empty_direction()
    if not text:
        return out
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(">") or line.startswith("`"):
            continue
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().upper()
        if key in DIRECTION_FIELDS:
            out[key] = val.strip().strip("`").strip()
    if not out["MODE"]:
        out["MODE"] = "AUTO"
    if out["MODE"].upper() not in {"AUTO", "EXPLICIT"}:
        # Non-engine mode words still allowed; unknown → AUTO unless FOCUS set.
        if out.get("FOCUS"):
            out["MODE"] = "EXPLICIT"
        else:
            out["MODE"] = "AUTO"
    elif out["MODE"].upper() == "AUTO" and not any(
        out[k] for k in ("FOCUS", "INTENT", "HINT", "BOUNDARY")
    ):
        out["MODE"] = "AUTO"
    elif out.get("FOCUS") or out.get("INTENT") or out.get("HINT"):
        if out["MODE"].upper() == "AUTO" and out.get("FOCUS"):
            out["MODE"] = "EXPLICIT"
    return out


def direction_engine_violations(*values: str) -> list[str]:
    hits: list[str] = []
    for value in values:
        if not value:
            continue
        for m in ENGINE_ASSIGN_RE.finditer(value):
            key = m.group(1)
            if key not in hits:
                hits.append(key)
    return hits


def render_direction_md(fields: dict[str, str]) -> str:
    mode = (fields.get("MODE") or "AUTO").strip().upper()
    if mode not in {"AUTO", "EXPLICIT"}:
        mode = "EXPLICIT" if fields.get("FOCUS") else "AUTO"
    focus = fields.get("FOCUS") or ""
    intent = fields.get("INTENT") or ""
    hint = fields.get("HINT") or ""
    boundary = fields.get("BOUNDARY") or ""
    return (
        "# CURRENT_DIRECTION — steering wheel (layer ⑥b)\n"
        "\n"
        "`/direction` rewrites **this file only**. It must never change\n"
        "MAX_ACTIVE_SUBAGENTS, Lake, CORE, promotion gates, freeze, or constitution.\n"
        "`/architecture` may change the engine. Ordinary chat must not.\n"
        "`/goal` still owns the long-term full-text Leanization campaign in\n"
        "`campaign/CURRENT_GOAL.md`. This file is the short-horizon FOCUS only.\n"
        "\n"
        "```text\n"
        f"MODE: {mode}\n"
        f"FOCUS: {focus}\n"
        f"INTENT: {intent}\n"
        f"HINT: {hint}\n"
        f"BOUNDARY: {boundary}\n"
        "```\n"
        "\n"
        "When MODE is AUTO (or FOCUS is empty), the planner picks the highest-value\n"
        "frontier by dependency bearing × closeness × semantic confidence × reuse.\n"
        "Do not put scheduler integers here.\n"
    )


def load_direction(root: Path) -> dict[str, str]:
    path = direction_path(root)
    if not path.is_file():
        return empty_direction()
    return parse_direction_text(path.read_text(encoding="utf-8", errors="replace"))


def write_direction(root: Path, fields: dict[str, str]) -> Path:
    path = direction_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_direction_md(fields), encoding="utf-8")
    return path


def findings_cluster_counts(findings_path: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    if not findings_path.is_file():
        return counts
    for line in findings_path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        status = str(rec.get("status") or rec.get("verdict") or "").strip().upper()
        if status in {"INVALIDATED", "DUPLICATE", "SUPERSEDED", "COMPRESSED"}:
            continue
        key = str(
            rec.get("duplicate_of")
            or rec.get("novelty_key")
            or rec.get("cluster")
            or rec.get("finding_id")
            or ""
        ).strip()
        if not key:
            continue
        counts[key] = counts.get(key, 0) + 1
    return counts


FRONTIER_CHANNEL_MAP = {
    "THESIS-L3.8": ("altrep", "struct", "xcheck", "source"),
    "THESIS-L3.10": ("altrep", "source", "xcheck"),
    "THESIS-L3.3": ("struct", "source", "mathlib", "xcheck"),
    "THESIS-L2.13": ("struct", "mathlib", "xcheck"),
    "THESIS-L2.14": ("struct", "mathlib", "source"),
    "THESIS-L2.16": ("mathlib", "source", "struct"),
    "THESIS-L2.12": ("struct", "source", "xcheck"),
    "THESIS-P2.20": ("source", "mathlib", "hand"),
    "THESIS-P2.21": ("source", "mathlib", "hand"),
    "THESIS-L2.18": ("struct", "source", "xcheck"),
}

GOAL_ALIASES = (
    ("Q22", "THESIS-L3.8"),
    ("L3.3", "THESIS-L3.3"),
    ("3.3", "THESIS-L3.3"),
    ("Q21", "THESIS-L2.13"),
    ("Q04", "THESIS-L2.14"),
    ("Q08", "THESIS-L2.18"),
    ("P2.20", "THESIS-P2.20"),
    ("2.20", "THESIS-P2.20"),
    ("P2.21", "THESIS-P2.21"),
    ("T-014", "THESIS-L3.10"),
    ("3.8", "THESIS-L3.8"),
)

CLOSED_TRUTH = frozenset({
    "VERIFIED",
    "VERIFIED_ON_APPLICATION_DOMAIN",
})
FIBRE_PREFIXES = ("TASK-AUTM2-XP-", "TASK-AUTM2-YP-")


def _read_jsonl_dicts(path: Optional[Path]) -> list[dict[str, Any]]:
    if path is None or not Path(path).is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def _normalize_dep_token(tok: str) -> str:
    t = str(tok or "").strip()
    if not t:
        return ""
    if t.startswith("THESIS-") or t.startswith("EXT-"):
        return t
    if re.match(r"^[LDTP]\d+\.\d+", t):
        return f"THESIS-{t}"
    return t


def _theorem_dependents(theorems: list[dict[str, Any]]) -> dict[str, list[str]]:
    deps: dict[str, list[str]] = {}
    ids = {str(r.get("theorem_id") or "") for r in theorems}
    for rec in theorems:
        tid = str(rec.get("theorem_id") or "")
        raw = str(rec.get("dependencies") or "")
        for part in raw.split(","):
            dep = _normalize_dep_token(part)
            if not dep or dep not in ids:
                continue
            deps.setdefault(dep, []).append(tid)
    return deps


def _goal_priors(goal_text: str) -> dict[str, float]:
    priors = {
        "THESIS-L3.8": 1.00,
        "THESIS-L3.3": 0.95,
        "THESIS-L2.13": 0.90,
        "THESIS-L3.10": 0.85,
        "THESIS-L2.16": 0.78,
        "THESIS-L2.12": 0.76,
        "THESIS-L2.14": 0.70,
        "THESIS-L2.18": 0.62,
        "THESIS-P2.20": 0.55,
        "THESIS-P2.21": 0.55,
    }
    blob = (goal_text or "").upper()
    for key, tid in GOAL_ALIASES:
        if key.upper() in blob:
            priors[tid] = max(priors.get(tid, 0.4), 0.85)
    return priors


def _focus_matches(blob: str, rec: dict[str, Any]) -> bool:
    if not blob:
        return False
    hay = " ".join(
        str(rec.get(k) or "")
        for k in ("theorem_id", "notes", "root_debt", "application_domain", "target")
    ).lower()
    return any(tok and tok in hay for tok in re.findall(r"[a-z0-9.]+", blob))


def classify_residual_actionability(rec: dict[str, Any]) -> tuple[bool, str, str]:
    """Classify whether a nonterminal theorem row exposes a usable next action.

    Registry rows are allowed to remain mathematically unfinished without being
    scheduler work.  In particular, an EXTERNAL_BLOCK row or a note that only
    says to keep an external edge open must not outrank a concrete parent
    obligation merely because it has a Lean declaration attached to it.
    """
    matrix = rec.get("completion_matrix")
    matrix = matrix if isinstance(matrix, dict) else {}
    root_debt = str(rec.get("root_debt") or "").strip()
    missing_edge = str(matrix.get("missing_dependency_edge") or "").strip()
    next_attack = str(matrix.get("next_minimal_attack") or "").strip()
    residual = " | ".join(item for item in (root_debt, missing_edge, next_attack) if item)
    if not residual:
        return False, "", "no explicit residual obligation"

    terminal = str(rec.get("proof_terminal_status") or "").upper()
    tid = str(rec.get("theorem_id") or "").strip()
    if terminal == "EXTERNAL_BLOCK" or tid.startswith("EXT-"):
        return False, residual, "SOURCE_UNAVAILABLE: external literature source verification required"

    if terminal in {"PARTIAL_PROOF", "CONDITIONAL_REDUCTION"}:
        return True, residual, "MATH_PROOF_GAP: explicit mathematical obligation identified"

    if next_attack and _ACTIONABLE_ATTACK_RE.search(next_attack):
        return True, residual, "ACTIONABLE_ATTACK: next_minimal_attack contains an explicit action verb"

    if root_debt:
        return True, residual, "root_debt names a residual obligation"

    return False, residual, "residual text is external, advisory, or non-actionable"


def score_frontier_candidates(
    *,
    theorems: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    cluster_counts: dict[str, int],
    goal_text: str = "",
    focus_blob: str = "",
) -> list[dict[str, Any]]:
    """Score live THESIS gaps. Does not change scheduler/Lake/CORE/freeze."""
    dependents = _theorem_dependents(theorems)
    max_dep = max((len(v) for v in dependents.values()), default=1)
    priors = _goal_priors(goal_text)
    findings_by_th: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        tid = str(f.get("theorem_id") or "").strip()
        if tid:
            findings_by_th.setdefault(tid, []).append(f)
    scored: list[dict[str, Any]] = []
    for rec in theorems:
        tid = str(rec.get("theorem_id") or "")
        if not tid.startswith("THESIS-"):
            continue
        if any(tid.startswith(p) for p in FIBRE_PREFIXES):
            continue
        truth = str(rec.get("source_status") or rec.get("verdict") or "").upper()
        if truth in CLOSED_TRUTH and not str(rec.get("root_debt") or "").strip():
            continue
        n_dep = len(dependents.get(tid, []))
        dependency_bearing = min(1.0, (n_dep / max_dep) * 0.55 + priors.get(tid, 0.25))
        proof = str(rec.get("proof_status") or "").lower()
        terminal = str(rec.get("proof_terminal_status") or "").upper()
        actionable, residual, actionability_reason = classify_residual_actionability(rec)
        closeness = {
            "in_progress": 0.82,
            "kernel_checked_slice": 0.68,
            "counterexample_kernel_checked": 0.58,
            "none": 0.28,
            "textbook_unchecked": 0.22,
        }.get(proof, 0.40)
        debt = str(rec.get("root_debt") or "")
        if residual:
            closeness = min(1.0, closeness + 0.08)
        else:
            closeness = max(0.12, closeness - 0.08)
        if "BLOCKED_EXTERNAL" in debt.upper():
            closeness = max(0.15, closeness - 0.20)
        if not str(rec.get("lean_decl") or "").strip():
            closeness = max(0.12, closeness - 0.08)
        frows = findings_by_th.get(tid, [])
        verdicts = {str(f.get("verdict") or "").upper() for f in frows}
        if "INHABITED" in verdicts:
            semantic = 0.76
        elif "CE" in verdicts:
            semantic = 0.72
        elif "EXACT_GAP" in verdicts:
            semantic = 0.58
        elif "FAIL_AS" in verdicts:
            semantic = 0.60
        elif truth == "CONFIRMED_SOURCE_TYPO":
            semantic = 0.70
        elif truth == "REJECTED_AS_STATED":
            semantic = 0.66
        else:
            semantic = 0.46
        reuse = 0.40
        if str(rec.get("application_domain") or "").strip():
            reuse += 0.25
        if n_dep:
            reuse += min(0.25, 0.08 * n_dep)
        if any(str(f.get("reusable_lemma") or "").strip() for f in frows):
            reuse += 0.10
        reuse = min(1.0, reuse)
        novelty_keys = [str(f.get("novelty_key") or "") for f in frows]
        saturated = any(cluster_counts.get(k, 0) >= SYNTHESIS_CLUSTER_THRESHOLD for k in novelty_keys if k)
        novelty = 0.18 if saturated else 0.86
        cost = 0.48
        if proof in {"in_progress", "kernel_checked_slice"} and str(rec.get("lean_decl") or "").strip():
            cost = 0.38
        if not str(rec.get("lean_decl") or "").strip():
            cost = 0.72
        if "BLOCKED_EXTERNAL" in debt.upper():
            cost = 0.90
        if tid in {"THESIS-T3.11", "THESIS-T3.17"}:
            novelty = min(novelty, 0.20)
            dependency_bearing *= 0.35
        if terminal in {"PARTIAL_PROOF", "EXTERNAL_BLOCK"} and not actionable:
            # An unfinished row without a live, evidence-backed next action is
            # a status item, not a schedulable work item.  Keep it visible in
            # ranking output, but make it impossible for it to win over a
            # concrete parent obligation.
            dependency_bearing *= 0.45
            closeness = min(closeness, 0.25)
            reuse = min(reuse, 0.50)
            novelty = min(novelty, 0.20)
            cost = max(cost, 0.90)
        if focus_blob and actionable and _focus_matches(focus_blob, rec):
            dependency_bearing = min(1.0, dependency_bearing + 0.20)
            closeness = min(1.0, closeness + 0.08)
        score = (
            0.28 * dependency_bearing
            + 0.22 * closeness
            + 0.18 * semantic
            + 0.14 * reuse
            + 0.10 * novelty
            + 0.08 * (1.0 - cost)
        )
        why = (
            f"bearing={dependency_bearing:.2f} close={closeness:.2f} "
            f"sem={semantic:.2f} reuse={reuse:.2f} nov={novelty:.2f} "
            f"cost={cost:.2f} deps={n_dep} proof={proof or 'n/a'} "
            f"actionable={'yes' if actionable else 'no'}"
        )
        scored.append({
            "id": tid,
            "score": round(score, 4),
            "why": why,
            "dependency_bearing": round(dependency_bearing, 3),
            "closeness_to_closure": round(closeness, 3),
            "semantic_confidence": round(semantic, 3),
            "reuse_value": round(reuse, 3),
            "novelty": round(novelty, 3),
            "estimated_cost": round(cost, 3),
            "actionable": actionable,
            "residual_obligation": residual,
            "actionability_reason": actionability_reason,
        })
    scored.sort(key=lambda r: r["score"], reverse=True)
    return scored


def plan_from_direction(
    fields: dict[str, str],
    *,
    cluster_counts: Optional[dict[str, int]] = None,
    root: Optional[Path] = None,
    theorems_path: Optional[Path] = None,
    findings_path: Optional[Path] = None,
    tasks_path: Optional[Path] = None,
    goal_path: Optional[Path] = None,
    theorems: Optional[list[dict[str, Any]]] = None,
    findings: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Expand CURRENT_DIRECTION; a versioned literature goal has its own frontier."""
    if root is not None:
        if active_program(Path(root)):
            return planner_projection(Path(root))
    cluster_counts = cluster_counts or {}
    mode = (fields.get("MODE") or "AUTO").upper()
    blob = " ".join(fields.get(k) or "" for k in DIRECTION_FIELDS).lower()
    selected: list[str] = []

    def add(name: str) -> None:
        if name not in selected:
            selected.append(name)

    if any(w in blob for w in ("source", "spec", "ocr", "tex", "literal")):
        add("source")
    if any(w in blob for w in ("hand", "proof", "write")):
        add("hand")
    if any(w in blob for w in ("ce", "counterexample", "small model", "finite model")):
        add("ce")
    if any(w in blob for w in ("matrix", "module", "divisibility", "represent")):
        add("altrep")
        add("struct")
    if any(w in blob for w in ("mathlib", "api")):
        add("mathlib")
    if any(w in blob for w in ("lean", "kernel", "prep")):
        add("leanprep")
    if any(w in blob for w in ("xcheck", "xv", "independent", "red-team")):
        add("xcheck")
    if any(w in blob for w in ("downstream", "consequence", "bearing")):
        add("downstream")
    if any(w in blob for w in ("compress", "synthesis", "promote")):
        add("synthesis")
    if any(w in blob for w in ("3.3", "extension", "lift", "cohomology")):
        add("struct")
        add("altrep")
        add("source")

    if root is not None:
        theorems_path = theorems_path or (Path(root) / "docs" / "registry" / "theorems.jsonl")
        findings_path = findings_path or (Path(root) / "docs" / "registry" / "findings.jsonl")
        goal_path = goal_path or (Path(root) / "campaign" / "CURRENT_GOAL.md")
        tasks_path = tasks_path or (Path(root) / "docs" / "dispatch" / "tasks.jsonl")
    th_rows = theorems if theorems is not None else _read_jsonl_dicts(theorems_path)
    fd_rows = findings if findings is not None else _read_jsonl_dicts(findings_path)
    goal_text = ""
    if goal_path is not None and Path(goal_path).is_file():
        goal_text = Path(goal_path).read_text(encoding="utf-8", errors="replace")
    ranked = score_frontier_candidates(
        theorems=th_rows,
        findings=fd_rows,
        cluster_counts=cluster_counts,
        goal_text=goal_text,
        focus_blob=blob if mode == "EXPLICIT" else "",
    )
    if not ranked:
        # Live DAG unavailable: still pick the campaign parent, never generic four channels.
        ranked = [{
            "id": "THESIS-L3.8",
            "score": 0.72,
            "why": "fallback Q22/3.8 parent; live theorem DAG unavailable",
            "dependency_bearing": 1.0,
            "closeness_to_closure": 0.5,
            "semantic_confidence": 0.5,
            "reuse_value": 0.7,
            "novelty": 0.8,
            "estimated_cost": 0.5,
        }]
    top = next((item for item in ranked if item.get("actionable", True)), ranked[0])
    alts = [
        r["id"]
        for r in ranked
        if r["id"] != top["id"] and r.get("actionable", True)
    ][:3]
    if mode != "EXPLICIT" or not selected:
        for ch in FRONTIER_CHANNEL_MAP.get(top["id"], ("altrep", "struct", "xcheck")):
            add(ch)

    saturated = sorted(
        k for k, n in cluster_counts.items() if n >= SYNTHESIS_CLUSTER_THRESHOLD
    )
    if saturated:
        add("synthesis")

    next_rep = REPRESENTATION_LADDER[0]
    if any(w in blob for w in ("weaken", "hypothesis")):
        next_rep = "counterexample"
    elif "ce" in blob or "counterexample" in blob:
        next_rep = "quotient_linearization"
    elif any(w in blob for w in ("matrix", "module")):
        next_rep = "small_p_computational"
    elif any(w in blob for w in ("extension", "3.3", "cohomology")):
        next_rep = "literature_minimal_interface"
    elif saturated:
        next_rep = "exact_gap_parent_lemmas"

    ask_user = "NONE"
    if "ambiguity" in blob or "human interpretation" in blob or "语义歧义" in blob:
        ask_user = "SOURCE_SEMANTIC_AMBIGUITY"
    elif " or " in (fields.get("FOCUS") or "") and "mainline" in blob:
        ask_user = "TWO_HIGH_VALUE_MAINLINES"

    return {
        "mode": mode,
        "selected_frontier": top["id"],
        "score": f"{top['score']:.4f}",
        "why": top["why"],
        "frontier_actionable": bool(top.get("actionable", True)),
        "residual_obligation": top.get("residual_obligation", ""),
        "actionability_reason": top.get("actionability_reason", ""),
        "alternatives": alts,
        "channels": selected,
        "saturated_clusters": saturated,
        "forbid_further_mint": saturated,
        "next_representation": next_rep,
        "ask_user": ask_user,
        "forbidden": ["parameter_grids", "autm2_xp_yp_fibres", "near_duplicate_routes"],
        "ladder": list(REPRESENTATION_LADDER),
    }


def extract_def_body(src: str, name: str) -> str:
    needle = f"def {name}("
    start = src.find(needle)
    if start < 0:
        return ""
    nxt = src.find("\ndef ", start + len(needle))
    return src[start:nxt] if nxt > 0 else src[start:]


PROBE_TARGETS = (
    "cmd_claim",
    "_allocate_spawn_slot",
    "can_admit_new_compile",
    "apply_memory_tick",
    "effective_lake_capacity",
    "sweep_stale",
    "claim_preflight",
    "build_refill_plan",
    "cmd_build_drain",
    "reap_finished_and_sweep_ghosts",
    "mark_ghost_running_build",
)


def coordinator_sources(coordinator_dir: Path) -> str:
    """Join every production module so a probe cannot miss its moved target."""
    parts: list[str] = []
    for path in sorted(coordinator_dir.glob("*.py")):
        if path.name.startswith("test_"):
            continue
        parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def architecture_regression_fails(coord_src: str, doc_texts: dict[str, str]) -> list[str]:
    """Detect live architectural regressions. Returns FAIL codes (empty = clean)."""
    fails: list[str] = []
    for target in PROBE_TARGETS:
        if f"def {target}(" not in coord_src:
            fails.append("probe_target_missing:" + target)
    claim = extract_def_body(coord_src, "cmd_claim")
    if re.search(r"memory_state\([^\)]*\)\s*==\s*['\"]RED['\"]", claim):
        fails.append("red_blocks_research_claim")
    if "emit(\"MEMORY_RED\")" in claim or "emit('MEMORY_RED')" in claim:
        fails.append("red_blocks_research_claim")

    slot = extract_def_body(coord_src, "_allocate_spawn_slot")
    if re.search(r'emit\("HOST_CRITICAL"\)', slot) or re.search(r"emit\('HOST_CRITICAL'\)", slot):
        fails.append("host_critical_blocks_spawn")

    admit = extract_def_body(coord_src, "can_admit_new_compile")
    if "mem not in" in admit or '"RED"' in admit or "'RED'" in admit:
        fails.append("memory_defers_compile")

    tick = extract_def_body(coord_src, "apply_memory_tick")
    if "FORCE1" in tick:
        fails.append("lake_hysteresis_penalty")
    eff = extract_def_body(coord_src, "effective_lake_capacity")
    if "lake_backoff" in eff or "FORCE1" in eff:
        fails.append("lake_hysteresis_penalty")

    sweep = extract_def_body(coord_src, "sweep_stale")
    if "release_held_slots" not in sweep:
        fails.append("stale_task_leaves_held_slot")

    preflight = extract_def_body(coord_src, "claim_preflight")
    if "literature_gate_preflight" not in preflight:
        fails.append("claim_missing_literature_gate")

    refill = extract_def_body(coord_src, "build_refill_plan")
    if "hm < res_lo" in refill and "naive_post" not in refill and "post_dispatch" not in refill:
        fails.append("pre_dispatch_scout")
    if "generate_scout = hm < res_lo" in refill:
        fails.append("pre_dispatch_scout")

    drain = extract_def_body(coord_src, "cmd_build_drain")
    if drain:
        if re.search(r'getattr\(args,\s*"exec_jobs",\s*False\)', drain):
            fails.append("drain_default_no_exec")
        if 'getattr(args, "wait"' not in drain and "getattr(args, 'wait'" not in drain:
            fails.append("drain_missing_optional_wait")
        if "wait_sync" not in drain:
            fails.append("drain_default_blocks_on_lake")

    reap = extract_def_body(coord_src, "reap_finished_and_sweep_ghosts")
    ghost_mark = extract_def_body(coord_src, "mark_ghost_running_build")
    if reap:
        if "query_failed" not in reap:
            fails.append("ghost_clean_exit_as_minus9")
        if re.search(r"ghost\s*=\s*not\s+pid_alive", reap):
            fails.append("ghost_clean_exit_as_minus9")
    if ghost_mark and "GHOST_RUNNING" not in ghost_mark:
        fails.append("ghost_clean_exit_as_minus9")

    for path, text in doc_texts.items():
        live = text
        # Historical / archive wording is allowed if marked HISTORY.
        if "HISTORY" in live[:400] and "archive" in path.replace("\\", "/"):
            continue
        if re.search(r"scout\s*\|\s*0\s*[–-]\s*1", live) and "HISTORY" not in live:
            fails.append(f"live_scout_0_1:{path}")
        if "at most one scout" in live.lower() and "HISTORY" not in live:
            fails.append(f"live_scout_at_most_one:{path}")
        if re.search(r"HOST_CRITICAL may pause", live) and "HISTORY" not in live:
            fails.append(f"host_critical_pauses_spawn_prose:{path}")
        # v2.3 P1-4: RAM controls Lake only. Any live doc that lists "memory"
        # as a research-dispatch condition is a policy contradiction (the old
        # `∧ memory` rule must not resurrect). Historical/archive wording is
        # skipped above via the HISTORY guard.
        if re.search(r"dispatch[^\n]{0,80}memory|memory[^\n]{0,60}dispatch", live) and "HISTORY" not in live:
            fails.append(f"arch_policy_contradiction_mem_dispatch:{path}")
        if path.replace("\\", "/") in {
            "CLAUDE.md",
            "docs/AGENT_WORKFLOW.md",
            ".cursor/rules/dispatch-pass-ab.mdc",
        }:
            if re.search(r"sync\s*&&\s*(coord\.py\s+)?doctor\s*&&\s*status", live):
                fails.append(f"bootstrap_doctor_before_harness:{path}")
        if path.replace("\\", "/") == "docs/dispatch/SCHEMA.md":
            if "READY → CLAIMED → RUNNING → {WAIT_BUILD" in live:
                fails.append("schema_wait_build_research_fsm")
            if "literature_claim_id" not in live or "LITERATURE_SCOUT" not in live:
                fails.append("schema_missing_literature_gate")
    return fails


def render_effective_policy(pol: dict[str, str], extras: dict[str, str]) -> str:
    """Render the sole generated policy projection from canonical TOML values."""
    matrix = execution_matrix(pol)

    def value(key: str, default: Any = "") -> str:
        raw = extras.get(key, default if default != "" else pol.get(key, ""))
        if isinstance(raw, bool):
            return "TRUE" if raw else "FALSE"
        return str(raw)

    lines = [
        "# EFFECTIVE POLICY — generated projection (V6)",
        "",
        "<!-- GENERATED: coordinator.toml canonical policy projection -->",
        f"<!-- POLICY_SHA256: {value('POLICY_SHA256', 'unknown')} -->",
        f"<!-- MATH_POLICY_SHA256: {value('MATH_POLICY_SHA256', 'unknown')} -->",
        "<!-- DO NOT EDIT; regenerate with coord.py policy-regenerate or execution-mode -->",
        "",
        "> Canonical source: [`config/coordinator.toml`](../config/coordinator.toml).",
        "> Runtime SQLite values are hash-bound projections; this file is not an input.",
        "> Mathematical goal: [`campaign/CURRENT_GOAL.md`](../campaign/CURRENT_GOAL.md).",
        "> Direction/priority: [`campaign/CURRENT_DIRECTION.md`](../campaign/CURRENT_DIRECTION.md).",
        "",
        "## Authority and status vocabulary",
        "",
        "```text",
        "AUTHORITY_MODEL=MAIN_CONTROL_PLANE",
        "LAUNCH_GATE=THUNDER_LAUNCH_READINESS_V5",
        "LAUNCH_REPORT_SCHEMA=THUNDER_LAUNCH_READINESS_REPORT_V5",
        "WORKER_SURFACE_SCHEMA=WORKER_API_SURFACE_V5",
        "LAUNCH_CONTROL_MANIFEST_SCHEMA=LAUNCH_CONTROL_MANIFEST_V5",
        "BOOTSTRAP_SECRET_REQUIRED=false",
        "MAIN_CAPABILITY_REQUIRED=false",
        "TOKEN_ROTATION_OR_EXPIRY_GATE=false",
        "PACKAGE_CERTIFIED=INDEPENDENT_PACKAGE_AUDIT",
        "LEAN_TREE_GREEN=B3_TREE_HEALTH",
        "CORE_OBJECT_SEMANTICS_CERTIFIED=REGISTRY_SEMANTIC_GATES",
        "```",
        "",
        "`PACKAGE_CERTIFIED`, `LEAN_TREE_GREEN`, and `CORE_OBJECT_SEMANTICS_CERTIFIED` are independent statuses; no single `certified=true` flag is authoritative.",
        "",
        "## Execution mode (derived from one key)",
        "",
        "```text",
        f"EXECUTION_MODE={matrix['EXECUTION_MODE']}",
        f"ROOT_INLINE_EXECUTION={'TRUE' if matrix['ROOT_INLINE_EXECUTION'] else 'FALSE'}",
        f"CHILD_SPAWN_ENABLED={'TRUE' if matrix['CHILD_SPAWN_ENABLED'] else 'FALSE'}",
        f"AGGRESSIVE_PARALLELISM={'TRUE' if matrix['AGGRESSIVE_PARALLELISM'] else 'FALSE'}",
        f"PARALLELISM_EXPECTED={'TRUE' if matrix['PARALLELISM_EXPECTED'] else 'FALSE'}",
        f"MAX_ACTIVE_WORKERS={matrix['MAX_ACTIVE_WORKERS']}",
        f"TARGET_ACTIVE_WORKERS={matrix['TARGET_ACTIVE_WORKERS']}",
        f"LAKE_SERIAL={'TRUE' if matrix['LAKE_SERIAL'] else 'FALSE'}",
        f"LAKE_GREEN_CAPACITY={matrix['LAKE_GREEN_CAPACITY']}",
        f"LAKE_AMBER_CAPACITY={matrix['LAKE_AMBER_CAPACITY']}",
        f"LAKE_NEVER_CAPACITY={matrix['LAKE_NEVER_CAPACITY']}",
        "NESTED_SPAWN=FALSE",
        "```",
        "",
        "- SINGLE: Main is `MAIN_INLINE` Coordinator + Executor + Integrator; child workers and refill/scout are zero/disabled. H=0 is normal.",
        f"- THUNDER: Main is Coordinator + Integrator and child workers are Executors; current cap is {matrix['MAX_ACTIVE_WORKERS']} with target {matrix['TARGET_ACTIVE_WORKERS']}. Leaf nesting remains forbidden.",
        "- Mode changes are made only by `coord.py execution-mode single|thunder` and are journaled; mathematics, semantic gates, registries, provenance, transactions, and audits are shared.",
        f"- Lake broker limits are independent of agent scheduling and clamped by canonical policy: current GREEN={matrix['LAKE_GREEN_CAPACITY']}/AMBER={matrix['LAKE_AMBER_CAPACITY']}/NEVER={matrix['LAKE_NEVER_CAPACITY']}; SINGLE remains serialized.",
        "",
        "## Mathematical policy (unchanged by execution mode)",
        "",
        "```text",
        f"CAMPAIGN_MODE={value('CAMPAIGN_MODE', 'NORMAL')}",
        f"MATH_ADVANCE={value('MATH_ADVANCE', 'TRUE')}",
        f"NEW_THEOREM_EXPLORATION={value('NEW_THEOREM_EXPLORATION', 'FALSE')}",
        f"NEW_SOURCE_FRONTIER_ADVANCE={value('NEW_SOURCE_FRONTIER_ADVANCE', 'TRUE')}",
        f"NEW_RESEARCH_FRONTIER_ADVANCE={value('NEW_RESEARCH_FRONTIER_ADVANCE', 'FALSE')}",
        "```",
        "",
        "## Dispatch, leases, and shared ledgers",
        "",
        "- Every task uses the claim/start/heartbeat/build-request/finish transaction path. SINGLE uses `MAIN_INLINE`; THUNDER child work uses `CHILD_WORKER` leases.",
        "- Shared findings/theorem/object/conjecture registries and human-check projections have one Main/integrator writer. Workers use structured handoff only.",
        "- A target/band is telemetry, never a reason to mint cards. SINGLE maintains the current card and a bounded successor priority queue; THUNDER may refill only when a value-bearing READY card exists.",
        "- Adapter, wrapper, and composition cards require one value basis plus a reference: `COMPLETION_GATE`, `ASSUMPTION_DELTA`, `EXACT_GAP`, `INFRA_REUSE`, or `COUNTEREXAMPLE_BOUNDARY`.",
        "",
        "## Build policy",
        "",
        "```text",
        "LEAN_FILE=B1",
        "LAKE_MODULE=B2",
        "LAKE_PROJECT_CHECK=B3",
        "B3_TRIGGERS=UNIT_BATCH,MERGE_BATCH,MODE_CHECKPOINT,RELEASE_PACKAGE,REGRESSION_SUSPECT",
        "B3_REUSE_WINDOW_SECONDS=3600",
        "B3_TREE_RED=BLOCK_RELEASE_AND_CERTIFICATION",
        "```",
        "",
        "B3 is admitted only for a natural unit/merge/checkpoint/release/regression trigger, with a checkpoint reference, production lease exclusion, content deduplication, and cooldown. A failed B3 records `TREE_RED`; it is never relabeled green.",
        "",
        "## Runtime telemetry",
        "",
        "```text",
        "TARGET_BAND_ROLE=TELEMETRY_ONLY",
        f"PREFERRED_ACTIVE_BAND={value('PREFERRED_ACTIVE_BAND', pol.get('PREFERRED_ACTIVE_BAND', '40..50'))}",
        f"ROOT_RESERVE_SLOTS={value('ROOT_RESERVE_SLOTS', '2')}",
        f"REFILL_THRESHOLD={value('REFILL_THRESHOLD', '42')}",
        f"LOW_NEVER_FILL={value('LOW_NEVER_FILL', 'TRUE')}",
        f"SUPPRESS_AUTM2_FIBRE_DISPATCH={value('SUPPRESS_AUTM2_FIBRE_DISPATCH', 'TRUE')}",
        f"FROZEN_PAIRWISE_311={value('FROZEN_PAIRWISE_311', 'TRUE')}",
        f"FROZEN_PAIRWISE_317={value('FROZEN_PAIRWISE_317', 'TRUE')}",
        "```",
        "",
        "No line-count, task-count, build-count, wave-count, or agent-count is a primary mathematics KPI. Primary KPIs are closed completion gates, reduced assumption delta, newly semantically certified source theorems, discharged exact gaps, verified external dependencies, B3 green stability, and unresolved blockers.",
        "",
    ]
    return "\n".join(lines).rstrip("\n")


def candidate_semantics(task_id: str) -> dict[str, Any]:
    """Main's per-candidate semantic verdict, or an empty record."""
    return CANDIDATE_SEMANTIC_AUDIT.get(str(task_id or "").strip(), {})


def candidate_requires_proof_route(task_id: str, fallback: bool) -> bool:
    audit = candidate_semantics(task_id)
    if "requires_proof_route" in audit:
        return bool(audit["requires_proof_route"])
    return bool(fallback)


def candidate_summary_counts(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Recompute auditable counts from exactly the rows supplied.

    This helper is intentionally layer-agnostic: callers pass either the full
    frozen entries, the semantic-audit records, or the final candidate rows.
    No statistic is copied from another layer.
    """
    materialized = [dict(row) for row in rows]
    decisions: dict[str, int] = {}
    route_status: dict[str, int] = {}
    task_class: dict[str, int] = {}
    math_n = 0
    proof_n = 0
    audited_n = 0
    for row in materialized:
        if bool(row.get("mathematical_bearing")):
            math_n += 1
        if bool(row.get("requires_proof_route")):
            proof_n += 1
        if bool(row.get("semantic_audit_present", row.get("semantic_task_type"))):
            audited_n += 1
        decision = str(row.get("decision") or "UNCLASSIFIED").split(":", 1)[0]
        decisions[decision] = decisions.get(decision, 0) + 1
        cls = str(row.get("task_class") or "UNCLASSIFIED")
        task_class[cls] = task_class.get(cls, 0) + 1
        if not bool(row.get("requires_proof_route")):
            route = "NOT_REQUIRED"
        elif bool(row.get("proof_route_resolved")):
            route = "RESOLVED"
        elif row.get("proof_route_ids"):
            route = "DECLARED_UNRESOLVED"
        else:
            route = "UNRESOLVED"
        route_status[route] = route_status.get(route, 0) + 1
    return {
        "count": len(materialized),
        "mathematical_bearing_true": math_n,
        "requires_proof_route_true": proof_n,
        "semantic_audit_present": audited_n,
        "route_status": dict(sorted(route_status.items())),
        "task_class": dict(sorted(task_class.items())),
        "decision": dict(sorted(decisions.items())),
    }


def build_candidate_summary(
    entries: list[dict[str, Any]], candidate_ids: list[str]
) -> dict[str, Any]:
    by_id = {str(row.get("task_id") or ""): row for row in entries}
    frozen_rows = list(entries)
    audit_rows: list[dict[str, Any]] = []
    for task_id, audit in sorted(CANDIDATE_SEMANTIC_AUDIT.items()):
        row = dict(audit)
        row["task_id"] = task_id
        row["semantic_audit_present"] = True
        row["task_class"] = str(audit.get("semantic_task_type") or "AUDITED")
        row["proof_route_resolved"] = bool(audit.get("proof_route_ids"))
        audit_rows.append(row)
    final_rows = [by_id[task_id] for task_id in candidate_ids if task_id in by_id]
    final_missing = [task_id for task_id in candidate_ids if task_id not in by_id]
    final_counts = candidate_summary_counts(final_rows)
    return {
        "all_frozen_counts": candidate_summary_counts(frozen_rows),
        "semantic_audit_counts": candidate_summary_counts(audit_rows),
        "final_candidate_counts": final_counts,
        "final_candidate_count": len(candidate_ids),
        "final_candidate_ids": list(candidate_ids),
        "final_candidate_missing_from_frozen_entries": final_missing,
        "invariants": {
            "final_candidate_count_equals_ids": final_counts["count"] == len(candidate_ids),
            "final_candidate_ids_unique": len(set(candidate_ids)) == len(candidate_ids),
        },
    }


def proof_route_exemption_valid(audit: dict[str, Any]) -> bool:
    """A ``requires_proof_route=false`` verdict must be earned, not inherited."""
    if bool(audit.get("requires_proof_route")):
        return True
    task_type = str(audit.get("semantic_task_type") or "").strip().upper()
    reason = str(audit.get("proof_route_exemption_reason") or "").strip()
    if not task_type:
        return False
    if bool(audit.get("mathematical_bearing")):
        return task_type in EXEMPT_MATH_TASK_TYPES and len(reason) >= 40
    return task_type in NON_MATH_TASK_TYPES and len(reason) >= 40
