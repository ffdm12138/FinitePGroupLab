#!/usr/bin/env python3
"""Snapshot Builder: sqlite events + registries → Markdown projections.

Does not call lake. Does not stamp CORE. Does not clobber RUNNING claims.
Official CERTIFIED_CORE.md is a pointer. Human rules live in CORE_PROMOTION_POLICY.md.
This pass always writes CERTIFIED_CORE.generated.md from objects.jsonl and does not stamp CORE.
"""

from __future__ import annotations

from program import program_snapshot_read, completion_boundary
from snapshot_tables import core_identity_match, md_cell, render_core_generated

import hashlib
import json
import os
import re
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import architecture_policy as _arch
import core
import policy
import store
import tasks
from status_framing import generated_only_tail

REQUIRED_OBJECT_FIELDS = (
    "object_id",
    "lean_decl",
    "module",
    "object_semantic",
    "source_relation",
    "core_status",
    "trust",
    "domain",
    "safe_for",
    "not_safe_for",
    "evidence",
    "updated_at",
)
CORE_STATUSES = frozenset({"IN_CORE", "CANDIDATE", "NOT_CORE"})
SOURCE_RELATIONS = frozenset({
    "EQUIVALENT_TO_SOURCE",
    "SOURCE_IMPLIES_OBJECT",
    "OBJECT_IMPLIES_SOURCE",
    "PARTIAL_SUPPORT",
    "CORRECTED_SOURCE",
    "INFRASTRUCTURE_ONLY",
    "COUNTEREXAMPLE_TO_SOURCE",
})
# Paper-level FAIL leftovers; must not appear as IN_CORE object identity.
# file ≠ object: MetaCycPAbelian.lean may host OBJ-IsPAbelian (n-exchange formula).
# Ban the Q01 leftover decl, not the filename (same pattern as MetaCycCard / Q03).
Q0_FORBIDDEN = (
    "Q01",
    "Q03",
    "Q04",
    "Q05",
    "Q06",
    "Q07",
    "Q08",
    "metaCyc_isPAbelian_odd",
    "FrattiniQuotientIso",
    "ClassTwoMetacyclic",
    "CyclicExtAbstract",
    "DerivedNotExponentP",
    "MetaCycU2",
)

STATUS_BEGIN = "<!-- GENERATED: runtime snapshot -->"
STATUS_END = "<!-- /GENERATED: runtime snapshot -->"
HISTORY_BEGIN = "<!-- HISTORY APPENDIX: snapshot never deletes below -->"
THEOREM_BEGIN = "<!-- GENERATED: theorem registry -->"
THEOREM_END = "<!-- /GENERATED: theorem registry -->"
GRAPH_BEGIN = "<!-- GENERATED: dependency graph -->"
GRAPH_END = "<!-- /GENERATED: dependency graph -->"
BOARD_BEGIN = "<!-- GENERATED: dispatch board -->"
BOARD_END = "<!-- /GENERATED: dispatch board -->"
STALE_PROJECTION_BANNER = "**STALE PROJECTION — QUERY SQLITE**"
DEFAULT_STALE_LAG_S = 120
PROGRESS_SNAPSHOT_REL = Path("docs") / "architecture" / "PROGRESS_SNAPSHOT.json"


def stale_lag_threshold() -> int:
    raw = (os.environ.get("COORD_PROJECTION_STALE_S") or "").strip()
    if not raw:
        return DEFAULT_STALE_LAG_S
    try:
        return max(1, int(raw))
    except ValueError:
        return DEFAULT_STALE_LAG_S
DO_NOT_EDIT_LINE = "> **GENERATED — DO NOT EDIT**"
HISTORICAL_KEY2_BANNER = (
    "> **HISTORICAL / NON-NORMATIVE.** S922 / KEY=2 concurrent-contract "
    "prose in this appendix is an archive snapshot, not live policy. "
    "Live numbers: [`config/coordinator.toml`](../config/coordinator.toml) "
    "(`LAKE_MAX_CAPACITY = 2`, inclusive occupancy cap). "
    "TARGET/BAND are TELEMETRY_ONLY and must not be used as spawn-if. "
    "KEY=4 never returns."
)
HEADER_LAST_EVENT_RE = re.compile(
    r"^LAST_MACHINE_EVENT=.*$", re.MULTILINE
)
HEADER_LAST_SNAP_RE = re.compile(r"^LAST_SNAPSHOT=.*$", re.MULTILINE)
HEADER_LAG_RE = re.compile(r"^PROJECTION_LAG_SECONDS=.*$", re.MULTILINE)
HEADER_STALE_RE = re.compile(r"^STALE_PROJECTION=.*$", re.MULTILINE)
STALE_BANNER_LINE_RE = re.compile(
    r"^> \*\*STALE PROJECTION — QUERY SQLITE\*\*.*$",
    re.MULTILINE,
)
EVENT_DAG_TYPES = ("TASK_DONE", "BUILD_PASS")
SEED_WATCH_TASKS = (
    ("WATCH-AUTM2", "MetaCyc.Aut"),
    ("WATCH-LEMMA38", "Lemma38"),
    ("WATCH-Q07", "Q07"),
)

CHAPTER_HEAD = {
    "1": "第一章 引言",
    "2": "第二章 预备知识",
    "3": "第三章 分类",
    "ext": "外部 / EXT-*",
}

BOARD_STATES = (
    "READY",
    "CLAIMED",
    "RUNNING",
    "WAIT_BUILD",
    "WAIT_PROMOTION",
    "WAIT_REVIEW",
    "WAIT_XCHECK",
    "BLOCKED",
    "FROZEN",
)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> Optional[datetime]:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def seconds_between(later: str, earlier: str) -> int:
    a = parse_iso(later)
    b = parse_iso(earlier)
    if a is None or b is None:
        return 0
    return max(0, int((a - b).total_seconds()))


def compute_projection_fields(
    *,
    last_event: str,
    last_snapshot: str,
    now: Optional[str] = None,
    stale_threshold: int = DEFAULT_STALE_LAG_S,
    freshly_written: bool = False,
) -> dict[str, Any]:
    """Lag = machine events ahead of the last written projection.

    After a successful snapshot (`freshly_written=True`) the view matches
    sqlite, so STALE_PROJECTION is FALSE and lag is 0.
    """
    ts = now or now_iso()
    event = last_event or "—"
    snap = last_snapshot or "—"
    if freshly_written:
        lag = 0
        stale = False
        snap = ts
    else:
        if last_event and last_snapshot:
            lag = seconds_between(last_event, last_snapshot)
            # If the snapshot is newer than the last event, lag is 0.
            if parse_iso(last_snapshot) and parse_iso(last_event):
                if parse_iso(last_snapshot) >= parse_iso(last_event):  # type: ignore[operator]
                    lag = 0
        elif last_snapshot:
            lag = seconds_between(ts, last_snapshot)
        else:
            lag = stale_threshold + 1 if last_event else 0
        stale = lag > int(stale_threshold)
    return {
        "last_machine_event": event,
        "last_snapshot": snap,
        "lag_seconds": int(lag),
        "stale": stale,
        "stale_flag": "TRUE" if stale else "FALSE",
        "stale_threshold": int(stale_threshold),
    }


def render_projection_header(fields: dict[str, Any]) -> str:
    lines = [
        f"LAST_MACHINE_EVENT={fields.get('last_machine_event') or '—'}",
        f"LAST_SNAPSHOT={fields.get('last_snapshot') or '—'}",
        f"PROJECTION_LAG_SECONDS={int(fields.get('lag_seconds') or 0)}",
        f"STALE_PROJECTION={fields.get('stale_flag') or ('TRUE' if fields.get('stale') else 'FALSE')}",
    ]
    stale = bool(fields.get("stale")) or str(fields.get("stale_flag") or "") == "TRUE"
    if stale:
        lag = int(fields.get("lag_seconds") or 0)
        thr = int(fields.get("stale_threshold") or DEFAULT_STALE_LAG_S)
        lines.append(
            f"> **{STALE_PROJECTION_BANNER}** "
            f"(lag {lag}s > {thr}s). Machine truth is `.coord/state.sqlite`."
        )
    return "\n".join(lines)


def projection_fields_from_conn(
    conn: sqlite3.Connection,
    *,
    freshly_written: bool,
    now: Optional[str] = None,
    stale_threshold: int = DEFAULT_STALE_LAG_S,
) -> dict[str, Any]:
    ts = now or now_iso()
    last_snap = store.meta_get(conn, "last_snapshot", "")
    last_event = store.meta_get(conn, "last_machine_event", "")
    row = conn.execute(
        "SELECT ts FROM events ORDER BY event_id DESC LIMIT 1"
    ).fetchone()
    latest_event = str(row["ts"] or "") if row is not None else ""
    # The event log is canonical.  A stale last_machine_event marker must not
    # make a projection look fresh when newer machine events already exist.
    if latest_event and (
        not last_event
        or not parse_iso(last_event)
        or (parse_iso(latest_event) and parse_iso(latest_event) > parse_iso(last_event))
    ):
        last_event = latest_event
    return compute_projection_fields(
        last_event=last_event,
        last_snapshot=last_snap,
        now=ts,
        stale_threshold=stale_threshold,
        freshly_written=freshly_written,
    )


def annotate_historical_contracts(text: str) -> str:
    """Mark S922/KEY=2 concurrent-contract prose HISTORICAL / NON-NORMATIVE.

    Live numbers live in config/coordinator.toml. Generated STATUS is not a
    second current contract. TARGET/BAND are telemetry-only.
    """
    if HISTORY_BEGIN not in text:
        return text
    before, after = text.split(HISTORY_BEGIN, 1)
    rest = after.lstrip("\r\n")
    old_banner = re.compile(
        r"^> \*\*HISTORICAL / NON-NORMATIVE\.\*\*.*$",
        re.MULTILINE,
    )
    if HISTORICAL_KEY2_BANNER not in rest:
        if old_banner.search(rest):
            rest = old_banner.sub(HISTORICAL_KEY2_BANNER, rest, count=1)
            after = "\n\n" + rest
        else:
            after = "\n\n" + HISTORICAL_KEY2_BANNER + "\n" + rest
        if not after.startswith("\n"):
            after = "\n" + after
    else:
        after = "\n\n" + rest if not after.startswith("\n") else after
    key2_pat = re.compile(
        r"KEY stays 2 \(`LEAN_BUILD_CAPACITY=2`; no KEY=1\)"
        r"(?: — \*\*HISTORICAL / NON-NORMATIVE\*\*;[^\n]*)?"
    )
    key2_repl = (
        "KEY stays 2 (`LEAN_BUILD_CAPACITY=2`; no KEY=1) "
        "— **HISTORICAL / NON-NORMATIVE**; live policy is "
        "`LAKE_MAX_CAPACITY = 2` in config/coordinator.toml "
        "(TARGET/BAND telemetry-only; KEY=4 never returns)"
    )
    after = key2_pat.sub(key2_repl, after)
    obsolete = re.compile(
        r"^> \*\*HISTORICAL / NON-NORMATIVE\.\*\*[^\n]*LEAN_BUILD_CAPACITY = 1[^\n]*\n?",
        re.MULTILINE,
    )
    after = obsolete.sub("", after)
    return before + HISTORY_BEGIN + after


def _header_block(fields: dict[str, Any]) -> str:
    return render_projection_header(fields) + "\n"


def stamp_projection_meta(
    path: Path,
    begin: str,
    end: str,
    fields: dict[str, Any],
) -> bool:
    """Patch LAST_* / STALE headers inside an existing generated block."""
    if not path.is_file():
        return False
    raw = path.read_bytes()
    nl = detect_nl(raw)
    text = raw.decode("utf-8")
    if text.startswith("\ufeff"):
        text = text[1:]
    if begin not in text or end not in text:
        return False
    before, rest = text.split(begin, 1)
    inner, after = rest.split(end, 1)
    header = _header_block(fields).rstrip("\n")
    body = inner
    body = STALE_BANNER_LINE_RE.sub("", body)
    if HEADER_LAST_EVENT_RE.search(body):
        body = HEADER_LAST_EVENT_RE.sub(
            f"LAST_MACHINE_EVENT={fields.get('last_machine_event') or '—'}", body, count=1
        )
        body = HEADER_LAST_SNAP_RE.sub(
            f"LAST_SNAPSHOT={fields.get('last_snapshot') or '—'}", body, count=1
        )
        body = HEADER_LAG_RE.sub(
            f"PROJECTION_LAG_SECONDS={int(fields.get('lag_seconds') or 0)}", body, count=1
        )
        body = HEADER_STALE_RE.sub(
            f"STALE_PROJECTION={fields.get('stale_flag') or 'FALSE'}", body, count=1
        )
        if fields.get("stale") or fields.get("stale_flag") == "TRUE":
            # Re-attach banner after STALE_PROJECTION line.
            flag_line = f"STALE_PROJECTION={fields.get('stale_flag') or 'TRUE'}"
            banner = render_projection_header(fields).splitlines()[-1]
            body = body.replace(flag_line, flag_line + "\n" + banner, 1)
    else:
        # Insert headers at the top of the generated inner block.
        stripped = body.lstrip("\r\n")
        body = "\n" + header + "\n" + stripped
        if not body.endswith("\n"):
            body += "\n"
    new_text = before + begin + body.rstrip() + "\n\n" + end + after
    write_text(path, new_text, nl)
    return True


def objects_path(root: Path) -> Path:
    return root / "docs" / "registry" / "objects.jsonl"


def theorems_path(root: Path) -> Path:
    return root / "docs" / "registry" / "theorems.jsonl"


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        rec = json.loads(s)
        if not isinstance(rec, dict):
            raise ValueError(f"{path}:{i}: expected object")
        rows.append(rec)
    return rows


def validate_object(rec: dict[str, Any], *, lineno: int = 0) -> list[str]:
    errs: list[str] = []
    where = f" line {lineno}" if lineno else ""
    for k in REQUIRED_OBJECT_FIELDS:
        if k not in rec:
            errs.append(f"missing {k}{where}")
    status = rec.get("core_status")
    if status not in CORE_STATUSES:
        errs.append(f"bad core_status={status!r}{where}")
    rel = rec.get("source_relation")
    if rel not in SOURCE_RELATIONS:
        errs.append(f"bad source_relation={rel!r}{where}")
    if not isinstance(rec.get("safe_for"), list):
        errs.append(f"safe_for must be array{where}")
    if not isinstance(rec.get("not_safe_for"), list):
        errs.append(f"not_safe_for must be array{where}")
    ev = rec.get("evidence")
    if not isinstance(ev, dict):
        errs.append(f"evidence must be object{where}")
    else:
        for k in ("probe", "handoff", "xcheck"):
            if k not in ev:
                errs.append(f"evidence missing {k}{where}")
        if "handoff" in ev and not isinstance(ev["handoff"], list):
            errs.append(f"evidence.handoff must be array{where}")
    oid = str(rec.get("object_id") or "")
    blob = " ".join(
        [
            oid,
            str(rec.get("lean_decl") or ""),
            str(rec.get("module") or ""),
            str(rec.get("label") or ""),
        ]
    )
    if rec.get("core_status") == "IN_CORE":
        for tok in Q0_FORBIDDEN:
            if tok in blob:
                errs.append(f"IN_CORE must not be {tok}{where}")
        if rec.get("object_semantic") != "OBJECT_SEMANTICALLY_CERTIFIED":
            errs.append(f"IN_CORE object_semantic must be certified{where}")
    return errs


def load_objects(path: Path) -> list[dict[str, Any]]:
    rows = load_jsonl(path)
    errs: list[str] = []
    seen: set[str] = set()
    for i, rec in enumerate(rows, 1):
        errs.extend(validate_object(rec, lineno=i))
        oid = str(rec.get("object_id") or "")
        if oid in seen:
            errs.append(f"duplicate object_id={oid} line {i}")
        seen.add(oid)
    if errs:
        raise ValueError("objects.jsonl schema errors:\n" + "\n".join(errs))
    return rows


def in_core(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    core = [r for r in rows if r.get("core_status") == "IN_CORE"]
    core.sort(key=lambda r: (int(r.get("core_order") or 10**9), str(r.get("object_id"))))
    return core




def task_counts(conn: sqlite3.Connection) -> dict[str, int]:
    out: dict[str, int] = {}
    for row in conn.execute("SELECT state, COUNT(*) AS n FROM tasks GROUP BY state"):
        out[str(row["state"])] = int(row["n"])
    return out


def tokens_used(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COALESCE(SUM(tokens), 0) AS n FROM builds WHERE state='RUNNING'"
    ).fetchone()
    return int(row["n"] if row else 0)


def last_events(conn: sqlite3.Connection, limit: int = 20) -> list[sqlite3.Row]:
    try:
        return list(
            conn.execute(
                "SELECT ts, event_type, task_id, run_id, object_id, build_id "
                "FROM events ORDER BY event_id DESC LIMIT ?",
                (limit,),
            )
        )
    except sqlite3.Error:
        return []


def event_dag_events(conn: sqlite3.Connection, limit: int = 40) -> list[sqlite3.Row]:
    """TASK_DONE / BUILD_PASS only. Not a theorem Proof DAG."""
    try:
        placeholders = ",".join("?" for _ in EVENT_DAG_TYPES)
        return list(
            conn.execute(
                "SELECT ts, event_type, task_id, run_id, object_id, build_id "
                f"FROM events WHERE event_type IN ({placeholders}) "
                "ORDER BY event_id DESC LIMIT ?",
                (*EVENT_DAG_TYPES, limit),
            )
        )
    except sqlite3.Error:
        return []


def watch_inbox_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    by_watch: dict[str, list[str]] = {}
    try:
        for row in conn.execute("SELECT owner_task_id, tag FROM watches"):
            by_watch.setdefault(str(row["owner_task_id"]), []).append(str(row["tag"]))
    except sqlite3.Error:
        pass
    inbox: dict[str, dict[str, int]] = {}
    try:
        for row in conn.execute(
            "SELECT owner_task_id, "
            "SUM(CASE WHEN acked=0 THEN 1 ELSE 0 END) AS unacked, "
            "COUNT(*) AS n FROM inbox GROUP BY owner_task_id"
        ):
            inbox[str(row["owner_task_id"])] = {
                "unacked": int(row["unacked"] or 0),
                "n": int(row["n"] or 0),
            }
    except sqlite3.Error:
        pass
    seed_ids = {tid for tid, _ in SEED_WATCH_TASKS}
    seeds: list[dict[str, Any]] = []
    for owner, default_tag in SEED_WATCH_TASKS:
        tags = by_watch.get(owner) or [default_tag]
        rec = inbox.get(owner) or {"unacked": 0, "n": 0}
        seeds.append(
            {
                "owner": owner,
                "tag": tags[0],
                "unacked": rec["unacked"],
                "n": rec["n"],
            }
        )
    other_owners = [k for k in by_watch if k not in seed_ids]
    other_unacked = sum(inbox.get(k, {}).get("unacked", 0) for k in other_owners)
    return {
        "seeds": seeds,
        "other_owners": len(other_owners),
        "other_unacked": other_unacked,
    }








def harness_h_note(harness_h: str) -> str:
    """H counts live direct workers only.

    Nested topology was removed permanently by the flat-topology repair
    (``MAX_AGENT_DEPTH=1``).  The historical "tree-wide = direct children +
    nested descendants" reading survives only in the non-normative appendix;
    it is not current semantics and must not be reintroduced here.
    """
    if harness_h == "UNKNOWN":
        return (
            "**H (live direct workers):** `UNKNOWN` — neither env "
            "`COORD_HARNESS_LIVE_COUNT` nor sqlite `meta.harness_live_count` is set. "
            "Root must `coord.py harness --root --count <H>` or "
"`coord.py harness --root --count <H>` "
            "(or `COORD_HARNESS_ROLE=root`) "
            "before `coord.py status` / `snapshot`. Leaves must not persist global H. "
            "Stale persist is doctor FAIL (`HARNESS_STALE`). "
            "Windows: `$env:COORD_HARNESS_LIVE_COUNT = '<H>'`. "
            "coord does not spawn and cannot count Cursor agents. "
            "`TRACKED_TASK_RUNS` is not H. "
            "**Nested topology: REMOVED** (`MAX_AGENT_DEPTH=1`); H counts live direct "
            "workers only and there are no nested descendants to count."
        )
    return (
        f"**H (live direct workers):** {harness_h} "
        "(env `COORD_HARNESS_LIVE_COUNT` or last root `coord.py harness --root --count`; "
        "live direct workers only; root not counted). "
        "**Nested topology: REMOVED** — the old \"tree-wide = direct children + nested "
        "descendants\" reading is HISTORY / NON-NORMATIVE and no longer applies."
    )


def render_inbox_section(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    a = lines.append
    a("### Inbox / watches")
    a("")
    a(
        "Seed watches `WATCH-AUTM2` / `WATCH-LEMMA38` / `WATCH-Q07` are kept. "
        "Empty inbox on 38 / Q07 is OK."
    )
    a("")
    a("| owner | tag | unacked | total |")
    a("|---|---|---|---|")
    for rec in summary.get("seeds") or []:
        note = " (empty OK)" if int(rec.get("n") or 0) == 0 else ""
        a(
            f"| `{md_cell(rec['owner'])}` | {md_cell(rec.get('tag') or '')} | "
            f"{rec.get('unacked', 0)}{note} | {rec.get('n', 0)} |"
        )
    a("")
    a(
        f"Other watch owners: {summary.get('other_owners', 0)} "
        f"(unacked {summary.get('other_unacked', 0)}). "
        "Aut-M2 fiber watches are not rewritten."
    )
    a("")
    return "\n".join(lines)


def field_unknown(row: dict[str, Any], key: str) -> str:
    if key not in row:
        return "UNKNOWN"
    v = row.get(key)
    if v is None:
        return "UNKNOWN"
    s = str(v).strip()
    return s if s else "UNKNOWN"


def render_status_block(
    *,
    revision: str,
    counts: dict[str, int],
    build_used: int,
    build_cap: int,
    core_jsonl: int,
    core_md: int,
    events: list[Any],
    objects_n: int,
    harness_h: str,
    inbox: Optional[dict[str, Any]] = None,
    projection: Optional[dict[str, Any]] = None,
) -> str:
    lines: list[str] = []
    a = lines.append
    a(DO_NOT_EDIT_LINE)
    a(
        "> **Generated view.** Machine truth = `.coord/state.sqlite` (WAL: tasks / leases / "
        "builds / **events** / **inbox** / **agent_slots**) + `docs/registry/objects.jsonl` + "
        "`docs/registry/theorems.jsonl`. Math agents must not hand-edit this file."
    )
    a("> Rebuild: `python tools/coordinator/coord.py snapshot` (no lake).")
    a(
        "> Live scheduling numbers: [`config/coordinator.toml`](../config/coordinator.toml). "
        "[EFFECTIVE_POLICY.md](./EFFECTIVE_POLICY.md) is a generated projection. "
        "TARGET/BAND are TELEMETRY_ONLY (not spawn-if). "
        "S922 leftovers below HISTORY are **HISTORICAL / NON-NORMATIVE**. KEY=4 never returns."
    )
    a(
        "> CORE membership is canonical in `objects.jsonl` (`core_status=IN_CORE`). "
        "Human gate (no membership list): [CORE_PROMOTION_POLICY.md](./CORE_PROMOTION_POLICY.md). "
        "Membership table: [CERTIFIED_CORE.generated.md](./CERTIFIED_CORE.generated.md) "
        "projected from `objects.jsonl`. Pointer: [CERTIFIED_CORE.md](./CERTIFIED_CORE.md)."
    )
    a(
        "> Other projections from this command: [COVERAGE.md](./COVERAGE.md), "
        "[THEOREM_REGISTRY.md](./THEOREM_REGISTRY.md), "
        "[DEPENDENCY_GRAPH.md](./DEPENDENCY_GRAPH.md), "
        "[DISPATCH_BOARD.md](./DISPATCH_BOARD.md)."
    )
    a(
        "> Handoffs in `Research/Handoffs/` are evidence, not the status database. "
        "Progress via `coord.py claim/start/lean/finish/event/inbox`."
    )
    a("")
    if projection:
        a(render_projection_header(projection))
        a("")
    a(f"**Revision:** `{revision}`")
    a("")
    a("| H | READY | DISPATCHABLE | CLAIMED | RUNNING | WAIT_BUILD | BUILD |")
    a("|---|---|---|---|---|---|---|")
    a(
        f"| {md_cell(harness_h)} | {counts.get('READY', 0)} | "
        f"{counts.get('DISPATCHABLE_READY', counts.get('READY', 0))} | "
        f"{counts.get('CLAIMED', 0)} | "
        f"{counts.get('RUNNING', 0)} | {counts.get('WAIT_BUILD', 0)} | "
        f"{build_used}/{build_cap} |"
    )
    a("")
    a(
        f"**CORE (IN_CORE):** {core_jsonl} from `objects.jsonl` · "
        f"official table: {core_md} · registry rows: {objects_n}"
    )
    if build_cap <= 1:
        build_note = (
            f"(effective `LAKE_EFFECTIVE_CAPACITY={build_cap}`; "
            "B1/B2/B3 share EFFECTIVE tokens; policy maximum is read from coordinator.toml)."
        )
    else:
        build_note = (
            f"(effective `LAKE_EFFECTIVE_CAPACITY={build_cap}`; "
            "two B1 OK; one heavy + one B1 OK; two heavies forbidden)."
        )
    a(
        f"**BUILD:** used {build_used} / cap {build_cap} {build_note}"
    )
    a("")
    a(harness_h_note(harness_h))
    a("")
    if inbox is not None:
        a(render_inbox_section(inbox).rstrip())
        a("")
    a("### Last 20 events")
    a("")
    a("| ts | type | task | run | object |")
    a("|---|---|---|---|---|")
    if not events:
        a("| — | — | — | — | — |")
    else:
        for ev in events:
            a(
                f"| {md_cell(ev['ts'])} | {md_cell(ev['event_type'])} | "
                f"{md_cell(ev['task_id'] or '—')} | {md_cell(ev['run_id'] or '—')} | "
                f"{md_cell(ev['object_id'] or '—')} |"
            )
    a("")
    return "\n".join(lines).rstrip() + "\n"




def render_objects_coverage(objects: list[dict[str, Any]]) -> str:
    counts = Counter(str(r.get("core_status") or "UNKNOWN") for r in objects)
    n_core = counts.get("IN_CORE", 0)
    lines = [
        "> **GENERATED — DO NOT EDIT**",
        "### Object registry (`docs/registry/objects.jsonl`)",
        "",
        "> Canonical CORE membership. **Not** a theorems.jsonl VERIFIED count. "
        "Missing paper-level `object_semantic` stays UNKNOWN on that file.",
        "",
        "```text",
        f"objects rows               {len(objects)}",
        f"IN_CORE                    {n_core}",
        f"CANDIDATE                  {counts.get('CANDIDATE', 0)}",
        f"NOT_CORE                   {counts.get('NOT_CORE', 0)}",
        "Q01–Q08                    not CORE (forbidden in objects schema)",
        "```",
        "",
    ]
    return "\n".join(lines)


def render_theorem_registry(rows: list[dict[str, Any]]) -> str:
    thesis_n = sum(1 for r in rows if str(r.get("theorem_id") or "").startswith("THESIS-"))
    ext_n = sum(1 for r in rows if str(r.get("theorem_id") or "").startswith("EXT-"))
    lines: list[str] = []
    a = lines.append
    a(DO_NOT_EDIT_LINE)
    a("> **Do not hand-edit the generated block.** Unknown semantic / two-axis fields stay `UNKNOWN`.")
    a("> This is **not** a VERIFIED list and **not** CERTIFIED CORE.")
    a("> Rebuild: `py -3 tools/coordinator/coord.py snapshot`.")
    a(f"> jsonl rows: {len(rows)} (THESIS-* {thesis_n}, EXT-* {ext_n}).")
    a("")
    by_ch: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        ch = str(r.get("chapter") or "").strip() or "ext"
        by_ch.setdefault(ch, []).append(r)
    order = [k for k in ("1", "2", "3", "ext") if k in by_ch]
    order.extend(sorted(k for k in by_ch if k not in order))
    for ch in order:
        a(f"## {CHAPTER_HEAD.get(ch, ch)}")
        a("")
        a(
            "| ID | SourceType | Location | LeanName | Dependencies | Status | "
            "proof_status | object_semantic | source_relation | Notes |"
        )
        a("|---|---|---|---|---|---|---|---|---|---|")
        for r in by_ch[ch]:
            a(
                f"| {md_cell(r.get('theorem_id') or '?')} | "
                f"{md_cell(r.get('source_type') or '')} | "
                f"{md_cell(r.get('source_location') or '')} | "
                f"{md_cell(r.get('lean_decl') or '—')} | "
                f"{md_cell(r.get('dependencies') or '—')} | "
                f"{md_cell(r.get('source_status') or 'UNKNOWN')} | "
                f"{md_cell(r.get('proof_status') or 'UNKNOWN')} | "
                f"{md_cell(field_unknown(r, 'object_semantic'))} | "
                f"{md_cell(field_unknown(r, 'source_relation'))} | "
                f"{md_cell(r.get('notes') or '', 180)} |"
            )
        a("")
    return "\n".join(lines).rstrip() + "\n"


def render_dependency_graph(
    rows: list[dict[str, Any]],
    dag_events: Optional[list[Any]] = None,
) -> str:
    lines: list[str] = []
    a = lines.append
    a(DO_NOT_EDIT_LINE)
    a(
        "> Paper-entry edges below come from `docs/registry/theorems.jsonl` field "
        "`dependencies`. The Event DAG section uses **only** sqlite `TASK_DONE` / "
        "`BUILD_PASS` rows when they exist. That is **not** a theorem Proof DAG; "
        "do not invent paper dependencies from events."
    )
    a("> Rebuild: `py -3 tools/coordinator/coord.py snapshot`.")
    a("")
    a("## Event DAG")
    a("")
    if dag_events:
        a(
            f"{len(dag_events)} sqlite event(s) of type `TASK_DONE` / `BUILD_PASS` "
            "(newest first; capped). Not a theorem dependency graph."
        )
        a("")
        a("| ts | type | task | run | object |")
        a("|---|---|---|---|---|")
        for ev in dag_events:
            a(
                f"| {md_cell(ev['ts'])} | {md_cell(ev['event_type'])} | "
                f"{md_cell(ev['task_id'] or '—')} | {md_cell(ev['run_id'] or '—')} | "
                f"{md_cell(ev['object_id'] or '—')} |"
            )
    else:
        a(
            "No `TASK_DONE` or `BUILD_PASS` events in sqlite yet. "
            "Agents emit `CLAIM` / `PROGRESS` / `BUILD_*` / `TASK_DONE` / "
            "`OBJECT_UPSERT` into `.coord/state.sqlite`; paper-entry edges below "
            "still come from `theorems.jsonl`."
        )
    a("")
    a("## Paper-entry edges (`theorems.jsonl`)")
    a("")
    a("| theorem_id | dependencies |")
    a("|---|---|")
    for r in rows:
        a(
            f"| {md_cell(r.get('theorem_id') or '?')} | "
            f"{md_cell(r.get('dependencies') or '—')} |"
        )
    a("")
    return "\n".join(lines).rstrip() + "\n"


def load_dispatch_rows(
    conn: sqlite3.Connection,
    jsonl_path: Optional[Path],
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    if jsonl_path is not None and jsonl_path.is_file():
        for rec in store.read_jsonl_records(jsonl_path):
            tid = str(rec.get("task_id") or "")
            if not tid:
                continue
            try:
                pri = int(rec.get("priority") or 5)
            except (TypeError, ValueError):
                pri = 5
            by_id[tid] = {
                "task_id": tid,
                "lane": rec.get("lane") or "",
                "target": rec.get("target") or "",
                "state": rec.get("state") or "",
                "priority": pri,
                "build_class": rec.get("build_class") or "B1",
                "blocker": rec.get("blocker") or "",
                "owner_run_id": rec.get("owner_run_id") or "",
                "source": "jsonl",
            }
    try:
        for row in conn.execute(
            "SELECT task_id, lane, target, state, priority, build_class, blocker, owner_run_id "
            "FROM tasks"
        ):
            by_id[str(row["task_id"])] = {
                "task_id": row["task_id"],
                "lane": row["lane"] or "",
                "target": row["target"] or "",
                "state": row["state"] or "",
                "priority": int(row["priority"] or 5),
                "build_class": row["build_class"] or "B1",
                "blocker": row["blocker"] or "",
                "owner_run_id": row["owner_run_id"] or "",
                "source": "sqlite",
            }
    except sqlite3.Error:
        pass
    rows = list(by_id.values())
    rows.sort(key=lambda r: (int(r.get("priority") or 5), str(r.get("task_id"))))
    return rows


def render_dispatch_board(
    rows: list[dict[str, Any]],
    counts: dict[str, int],
    inbox: Optional[dict[str, Any]] = None,
    projection: Optional[dict[str, Any]] = None,
) -> str:
    lines: list[str] = []
    a = lines.append
    a(DO_NOT_EDIT_LINE)
    a("> **Do not hand-edit.** Conflict: sqlite is runtime authority; jsonl is the plan source.")
    a("> Rebuild: `python tools/coordinator/coord.py snapshot`. Math agents must not patch this board.")
    a("> Consume **DISPATCHABLE** sqlite READY only. Aut-M2 XP/YP fibres may be sqlite READY but `claim` returns `DISPATCH_SUPPRESSED`. jsonl READY + sqlite DONE is not claimable. Do not flip DONE→READY.")
    a("> `PROMOTION_QUEUE.md` is not a dispatch queue. Numbers: [`config/coordinator.toml`](../config/coordinator.toml). TARGET/BAND telemetry-only.")
    a("")
    if projection:
        a(render_projection_header(projection))
        a("")
    if inbox is not None:
        bits = [
            f"{rec['owner']} unacked={rec['unacked']}/{rec['n']}"
            for rec in inbox.get("seeds") or []
        ]
        a(
            "Inbox: "
            + "; ".join(bits)
            + f". Other watch owners={inbox.get('other_owners', 0)}. "
            "Empty inbox on WATCH-LEMMA38 / WATCH-Q07 is allowed."
        )
        a("")
    a(
        f"sqlite counts: READY={counts.get('READY', 0)} "
        f"DISPATCHABLE_READY={counts.get('DISPATCHABLE_READY', counts.get('READY', 0))} "
        f"SUPPRESSED_AUTM2_FIBRE={counts.get('SUPPRESSED_AUTM2_FIBRE', 0)} "
        f"CLAIMED={counts.get('CLAIMED', 0)} RUNNING={counts.get('RUNNING', 0)} "
        f"WAIT_BUILD={counts.get('WAIT_BUILD', 0)} "
        f"WAIT_PROMOTION={counts.get('WAIT_PROMOTION', 0)} "
        f"BLOCKED={counts.get('BLOCKED', 0)} FROZEN={counts.get('FROZEN', 0)} "
        f"DONE={counts.get('DONE', 0)}"
    )
    a("")
    by_state: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_state.setdefault(str(r.get("state") or ""), []).append(r)
    ready_all = by_state.get("READY", [])
    fibres = [r for r in ready_all if policy.is_autm2_fibre_task_id(str(r.get("task_id") or ""))]
    dispatchable = [r for r in ready_all if r not in fibres]
    by_state["READY"] = dispatchable
    for state in BOARD_STATES:
        items = by_state.get(state, [])
        title = state
        if state == "READY":
            title = f"READY dispatchable ({len(items)}; sqlite READY={counts.get('READY', 0)})"
        a(f"## {title}")
        a("")
        if not items:
            a("_none_")
            a("")
            continue
        a("| TASK_ID | lane | target | pri | build | run / blocker |")
        a("|---|---|---|---|---|---|")
        for r in items:
            extra = r.get("owner_run_id") or r.get("blocker") or "—"
            a(
                f"| `{md_cell(r['task_id'])}` | {md_cell(r.get('lane') or '')} | "
                f"{md_cell(r.get('target') or '', 120)} | {r.get('priority')} | "
                f"{md_cell(r.get('build_class') or '')} | {md_cell(extra, 160)} |"
            )
        a("")
    a(f"## READY_SUPPRESSED_AUTM2_FIBRE ({len(fibres)})")
    a("")
    a(
        "Historical sqlite READY Aut-M2 XP/YP fibres. Not pairwise `FROZEN`. "
        "`claim --task` → `DISPATCH_SUPPRESSED` / `REASON=AUTM2_FIBRE`. "
        "Do not mint more. Q22 is the matrix/divisibility debt, not this grid."
    )
    a("")
    if fibres:
        sample = ", ".join(f"`{r['task_id']}`" for r in fibres[:8])
        more = f" … +{len(fibres) - 8}" if len(fibres) > 8 else ""
        a(f"Sample: {sample}{more}")
        a("")
    done_n = len(by_state.get("DONE", []))
    a(f"## DONE ({done_n})")
    a("")
    a(f"{done_n} tasks are `DONE` (not listed). Do not flip DONE→READY.")
    a("")
    return "\n".join(lines).rstrip() + "\n"


def detect_nl(raw: bytes) -> str:
    return "\r\n" if b"\r\n" in raw else "\n"


def ensure_history_prefix(after: str) -> str:
    if HISTORY_BEGIN in after:
        return after
    leftover = after.lstrip("\r\n")
    if not leftover.strip():
        return after
    if generated_only_tail(leftover):
        return after
    return f"\n\n{HISTORY_BEGIN}\n\n{leftover}"


def splice_status(text: str, inner: str) -> str:
    wrapped = f"{STATUS_BEGIN}\n{inner.rstrip()}\n\n{STATUS_END}"
    if STATUS_BEGIN in text and STATUS_END in text:
        before, rest = text.split(STATUS_BEGIN, 1)
        _, after = rest.split(STATUS_END, 1)
        return annotate_historical_contracts(
            before + wrapped + ensure_history_prefix(after)
        )
    lines = text.splitlines(keepends=True)
    if not lines:
        return annotate_historical_contracts(wrapped + "\n")
    heading = lines[0]
    if not heading.endswith("\n"):
        heading += "\n"
    rest = "".join(lines[1:])
    return annotate_historical_contracts(
        heading + "\n" + wrapped + ensure_history_prefix("\n" + rest)
    )


def splice_with_history(
    text: str,
    inner: str,
    begin: str,
    end: str,
    title: str,
) -> str:
    wrapped = f"{begin}\n{inner.rstrip()}\n\n{end}"
    if begin in text and end in text:
        before, rest = text.split(begin, 1)
        _, after = rest.split(end, 1)
        return before + wrapped + ensure_history_prefix(after)
    lines = text.splitlines(keepends=True)
    heading = lines[0] if lines else title + "\n"
    if not heading.endswith("\n"):
        heading += "\n"
    rest = "".join(lines[1:]) if lines else ""
    if not rest.strip():
        return heading + "\n" + wrapped + "\n"
    return heading + "\n" + wrapped + f"\n\n{HISTORY_BEGIN}\n" + rest


def write_text(path: Path, text: str, nl: str) -> None:
    body = text.replace("\r\n", "\n").replace("\n", nl)
    if not body.endswith(nl):
        body += nl
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body.encode("utf-8"))


def write_spliced(path: Path, inner: str, begin: str, end: str, title: str) -> None:
    if path.is_file():
        raw = path.read_bytes()
        nl = detect_nl(raw)
        text = raw.decode("utf-8")
        if text.startswith("\ufeff"):
            text = text[1:]
        write_text(path, splice_with_history(text, inner, begin, end, title), nl)
        return
    body = f"{title}\n\n{begin}\n{inner.rstrip()}\n\n{end}\n"
    write_text(path, body, "\n")


def _registry_import(root: Path):
    reg = root / "docs" / "registry"
    if str(reg) not in sys.path:
        sys.path.insert(0, str(reg))
    import generate_coverage as gc  # noqa: WPS433

    return gc


def _snapshot_runtime(root, db, jsonl_path, revision, *, stdout_only):
    counts: dict[str, int] = {}
    used = 0
    cap = 0
    events: list[Any] = []
    dag_events: list[Any] = []
    inbox: dict[str, Any] = {
        "seeds": [
            {"owner": tid, "tag": tag, "unacked": 0, "n": 0}
            for tid, tag in SEED_WATCH_TASKS
        ],
        "other_owners": 0,
        "other_unacked": 0,
    }
    dispatch_rows: list[dict[str, Any]] = []
    harness_h = "UNKNOWN"
    projection: dict[str, Any] = {}
    conn = store.connect(db, root)
    try:
        store.begin_immediate(conn)
        # Observe lifecycle state as stored; rendering must not kill builds,
        # requeue tasks, or release their leases/slots. Main performs stale
        # recovery explicitly through recover or status --sweep-stale.
        counts = task_counts(conn)
        used = tokens_used(conn)
        cap = store.get_capacity(conn, root)
        events = last_events(conn, 20)
        dag_events = event_dag_events(conn, 40)
        inbox = watch_inbox_summary(conn)
        dispatch_rows = load_dispatch_rows(conn, jsonl_path)
        suppressed = 0
        if policy.autm2_fibre_dispatch_suppressed(root):
            suppressed = sum(
                1
                for r in dispatch_rows
                if r.get("source") == "sqlite"
                and policy.is_autm2_fibre_task_id(str(r.get("task_id") or ""))
            )
        counts["SUPPRESSED_AUTM2_FIBRE"] = suppressed
        counts["DISPATCHABLE_READY"] = len(tasks.dispatchable_hm_rows(conn, root))
        harness_h = policy.harness_live_count_label(conn)
        projection = projection_fields_from_conn(
            conn,
            freshly_written=True,
            now=revision,
            stale_threshold=stale_lag_threshold(),
        )
        if not stdout_only:
            # Consume the canonical event cursor together with the rendered
            # projection.  Without this acknowledgement a stale marker can
            # survive a successful snapshot and make later health checks lie.
            if projection.get("last_machine_event"):
                store.meta_set(conn, "last_machine_event", str(projection["last_machine_event"]))
            store.meta_set(conn, "last_snapshot", revision)
            store.meta_set(conn, "projection_dirty", "0")
            store.meta_set(conn, "projection_force_immediate", "0")
            store.meta_set(conn, "done_since_snapshot", "0")
        conn.execute("COMMIT")
    finally:
        conn.close()
    return (counts, used, cap, events, dag_events, inbox, dispatch_rows,
            harness_h, projection)


def _emit_snapshot_summary(*, revision, counts, used, cap, core_rows, core_md,
                           rows, harness_h, inbox, projection, identity, emit):
    emit(f"SNAPSHOT_OK CORE_JSONL={len(core_rows)} CORE_MD={core_md} OBJECTS={len(rows)}")
    emit(f"BUILD={used}/{cap}")
    emit(f"H={harness_h}")
    emit(f"LAST_MACHINE_EVENT={projection.get('last_machine_event') or '—'}")
    emit(f"LAST_SNAPSHOT={projection.get('last_snapshot') or revision}")
    emit(f"PROJECTION_LAG_SECONDS={int(projection.get('lag_seconds') or 0)}")
    emit(f"STALE_PROJECTION={projection.get('stale_flag') or 'FALSE'}")
    if harness_h == "UNKNOWN":
        emit("HARNESS_LIVE_HINT=coord.py harness --root --count <tree H> (or COORD_HARNESS_ROLE=root / COORD_HARNESS_LIVE_COUNT)")
    emit(f"READY={counts.get('READY', 0)}")
    emit(f"CLAIMED={counts.get('CLAIMED', 0)}")
    emit(f"RUNNING={counts.get('RUNNING', 0)}")
    emit(f"WAIT_BUILD={counts.get('WAIT_BUILD', 0)}")
    for rec in inbox.get("seeds") or []:
        emit(f"INBOX_{rec['owner']}={rec['unacked']}/{rec['n']}")
    emit(f"INBOX_OTHER_OWNERS={inbox.get('other_owners', 0)}")
    if identity.get("ok"):
        emit(
            f"CORE_IDENTITY=MATCH jsonl={identity['jsonl_n']} generated={identity['official_n']} "
            "(objects.jsonl is membership; generated table is the projection)"
        )
    else:
        emit(
            f"CORE_IDENTITY=MISMATCH jsonl={identity['jsonl_n']} official={identity['official_n']} "
            f"missing={','.join(identity.get('missing_jsonl') or []) or '—'} "
            "(generated table is the membership projection)"
        )


def _write_snapshot_reports(*, root, status_path, core_generated_path, coverage_path,
                            theorem_registry_path, dependency_graph_path,
                            dispatch_board_path, frontier_path, inner, gen, rows,
                            theorem_rows, dag_events, dispatch_rows, counts, inbox,
                            projection, completed_write, emit):
    if status_path.is_file():
        raw = status_path.read_bytes()
        nl = detect_nl(raw)
        text = raw.decode("utf-8")
        if text.startswith("\ufeff"):
            text = text[1:]
        completed_write(write_text, status_path, splice_status(text, inner), nl)
    else:
        completed_write(write_text, status_path, f"# STATUS\n\n{STATUS_BEGIN}\n{inner}\n{STATUS_END}\n", "\n")
    emit(f"WROTE_STATUS={status_path}")
    completed_write(write_text, core_generated_path, gen, "\n")
    emit(f"WROTE_CORE_GENERATED={core_generated_path}")

    gc = _registry_import(root)
    cov_inner = gc.render(theorem_rows) + "\n" + render_objects_coverage(rows)
    if coverage_path.is_file():
        completed_write(gc.write_coverage, coverage_path, cov_inner)
    else:
        completed_write(write_text,
            coverage_path,
            f"# COVERAGE\n\n{gc.BEGIN}\n{cov_inner.rstrip()}\n\n{gc.END}\n",
            "\n",
        )
    emit(f"WROTE_COVERAGE={coverage_path}")

    completed_write(write_spliced,
        theorem_registry_path,
        render_theorem_registry(theorem_rows),
        THEOREM_BEGIN,
        THEOREM_END,
        "# THEOREM REGISTRY",
    )
    emit(f"WROTE_THEOREM_REGISTRY={theorem_registry_path}")
    completed_write(write_spliced,
        dependency_graph_path,
        render_dependency_graph(theorem_rows, dag_events),
        GRAPH_BEGIN,
        GRAPH_END,
        "# DEPENDENCY GRAPH",
    )
    emit(f"WROTE_DEPENDENCY_GRAPH={dependency_graph_path}")
    completed_write(write_spliced,
        dispatch_board_path,
        render_dispatch_board(dispatch_rows, counts, inbox, projection),
        BOARD_BEGIN,
        BOARD_END,
        "# DISPATCH BOARD",
    )
    emit(f"WROTE_DISPATCH_BOARD={dispatch_board_path}")

    try:
        import generate_frontier as gf  # noqa: WPS433
    except ImportError:
        gf = None
        coord_reg = root / "docs" / "registry"
        if str(coord_reg) not in sys.path:
            sys.path.insert(0, str(coord_reg))
        try:
            import generate_frontier as gf  # noqa: WPS433
        except ImportError:
            gf = None
    if gf is not None and frontier_path.is_file():
        handwritten = gf.handwritten_body(frontier_path.read_text(encoding="utf-8"))
        frontier_inner = gf.render_index(theorem_rows, handwritten, objects=rows)
        completed_write(gc.write_marked,
            frontier_path, frontier_inner, gf.BEGIN, gf.END, gf.FALLBACK_HEADING
        )
        emit(f"WROTE_FRONTIER={frontier_path}")
    elif frontier_path.is_file():
        emit(f"FRONTIER_SKIPPED={frontier_path}")

    emit("CORE_MEMBERSHIP=objects.jsonl")
    emit("OFFICIAL_CORE_MD=pointer (human gate CORE_PROMOTION_POLICY; table generated)")


def _write_snapshot_policy_progress(*, root, revision, counts, used, cap, harness_h,
                                   projection, theorem_rows, theorems_file,
                                   stdout_only, completed_write, emit):
    if not stdout_only:
        try:
            pol = policy.load_policy(root)
            extras = {
                "POLICY_SHA256": policy.policy_sha256(root),
                "MATH_POLICY_SHA256": policy.math_policy_sha256(pol),
                "SOFT_FILL_CEILING": str(policy.soft_fill_ceiling_from_policy(pol)),
                "AGGRESSIVE_PARALLELISM": (
                    "TRUE" if policy.policy_flag(pol, "AGGRESSIVE_PARALLELISM", True) else "FALSE"
                ),
                "LOW_NEVER_FILL": (
                    "TRUE" if policy.policy_flag(pol, "LOW_NEVER_FILL", True) else "FALSE"
                ),
                "WORKER_MAY_TASK_SPAWN": (
                    "TRUE" if policy.policy_flag(pol, "WORKER_MAY_TASK_SPAWN") else "FALSE"
                ),
                "SUPPRESS_AUTM2_FIBRE_DISPATCH": (
                    "TRUE" if policy.policy_flag(pol, "SUPPRESS_AUTM2_FIBRE_DISPATCH", True) else "FALSE"
                ),
                "FROZEN_AUTM2_XP_YP": (
                    "TRUE" if policy.policy_flag(pol, "FROZEN_AUTM2_XP_YP", True) else "FALSE"
                ),
                "FROZEN_PAIRWISE_311": (
                    "TRUE" if policy.policy_flag(pol, "FROZEN_PAIRWISE_311", True) else "FALSE"
                ),
                "FROZEN_PAIRWISE_317": (
                    "TRUE" if policy.policy_flag(pol, "FROZEN_PAIRWISE_317", True) else "FALSE"
                ),
                "LAKE_ADAPTIVE_BACKOFF": (
                    "TRUE" if policy.policy_flag(pol, "LAKE_ADAPTIVE_BACKOFF", True) else "FALSE"
                ),
                "READY_RESERVOIR_TARGET": pol.get("READY_RESERVOIR_TARGET", "20..30"),
                "GREEN_AVAILABLE_PCT": str(
                    policy.policy_int(pol, "GREEN_AVAILABLE_PCT", core.DEFAULT_GREEN_AVAILABLE_PCT)
                ),
                "AMBER_AVAILABLE_PCT": str(
                    policy.policy_int(pol, "AMBER_AVAILABLE_PCT", core.DEFAULT_AMBER_AVAILABLE_PCT)
                ),
                "CRITICAL_AVAILABLE_PCT": str(
                    policy.policy_int(pol, "CRITICAL_AVAILABLE_PCT", core.DEFAULT_CRITICAL_AVAILABLE_PCT)
                ),
                "SPAWN_CONTRACT": core.SPAWN_CONTRACT,
                "ARCH_FREEZE_VERSION": core.ARCH_FREEZE_VERSION,
                "TARGET_ACTIVE_SUBAGENTS": str(policy.target_active_from_policy(pol)),
                "PREFERRED_ACTIVE_BAND": "{}..{}".format(*policy.preferred_band_from_policy(pol)),
            }
            policy_path = root / "docs" / "EFFECTIVE_POLICY.md"
            completed_write(write_text, policy_path, _arch.render_effective_policy(pol, extras), "\n")
            emit(f"WROTE_EFFECTIVE_POLICY={policy_path}")
            terminal_counts = Counter(
                str(row.get("proof_terminal_status") or "UNKNOWN")
                for row in theorem_rows
                if isinstance(row, dict)
            )
            registry_bytes = theorems_file.read_bytes() if theorems_file.is_file() else b""
            config_path = root / "config" / "coordinator.toml"
            config_bytes = config_path.read_bytes() if config_path.is_file() else b""
            progress_snapshot = {
                "schema_version": "PROGRESS_SNAPSHOT_V1",
                "generated_at_utc": revision,
                "generator": "coord.py snapshot",
                "execution_mode": policy.execution_mode(pol),
                "policy_sha256": hashlib.sha256(config_bytes).hexdigest(),
                "theorem_registry": {
                    "path": "docs/registry/theorems.jsonl",
                    "sha256": hashlib.sha256(registry_bytes).hexdigest(),
                    "total_source_nodes": len(theorem_rows),
                    "proof_terminal_status_counts": dict(sorted(terminal_counts.items())),
                    "open_ids": sorted(
                        str(row.get("theorem_id") or "")
                        for row in theorem_rows
                        if row.get("proof_terminal_status") == "OPEN"
                    ),
                    "partial_ids": sorted(
                        str(row.get("theorem_id") or "")
                        for row in theorem_rows
                        if row.get("proof_terminal_status") == "PARTIAL_PROOF"
                    ),
                    "external_block_ids": sorted(
                        str(row.get("theorem_id") or "")
                        for row in theorem_rows
                        if row.get("proof_terminal_status") == "EXTERNAL_BLOCK"
                    ),
                },
                "coordinator": {
                    "task_counts": dict(sorted(counts.items())),
                    "build_used": used,
                    "build_cap": cap,
                    "harness": harness_h,
                    "projection": {
                        "last_machine_event": projection.get("last_machine_event") or "",
                        "last_snapshot": projection.get("last_snapshot") or revision,
                        "stale": projection.get("stale_flag") or "FALSE",
                    },
                },
                "completion_boundary": completion_boundary(root),
            }
            progress_path = root / PROGRESS_SNAPSHOT_REL
            completed_write(write_text,
                progress_path,
                json.dumps(progress_snapshot, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                "\n",
            )
            emit(f"WROTE_PROGRESS_SNAPSHOT={progress_path}")
        except Exception as exc:
            emit(f"EFFECTIVE_POLICY_ERROR={type(exc).__name__}:{exc}")
            return 2
    return 0


@program_snapshot_read
def run_snapshot(
    *,
    root: Path,
    db: Path,
    jsonl_path: Optional[Path] = None,
    status_path: Optional[Path] = None,
    core_generated_path: Optional[Path] = None,
    objects_file: Optional[Path] = None,
    theorems_file: Optional[Path] = None,
    coverage_path: Optional[Path] = None,
    theorem_registry_path: Optional[Path] = None,
    dependency_graph_path: Optional[Path] = None,
    dispatch_board_path: Optional[Path] = None,
    frontier_path: Optional[Path] = None,
    stdout_only: bool = False,
    emit=print,
    write_observer=None,
) -> int:
    def completed_write(writer, path, *values):
        if write_observer is not None:
            write_observer(path, "before")
        result = writer(path, *values)
        if write_observer is not None:
            write_observer(path, "after")
        return result

    status_path = status_path or (root / "docs" / "STATUS.md")
    core_generated_path = core_generated_path or (root / "docs" / "CERTIFIED_CORE.generated.md")
    objects_file = objects_file or objects_path(root)
    theorems_file = theorems_file or theorems_path(root)
    jsonl_path = jsonl_path or (root / "docs" / "dispatch" / "tasks.jsonl")
    coverage_path = coverage_path or (root / "docs" / "COVERAGE.md")
    theorem_registry_path = theorem_registry_path or (root / "docs" / "THEOREM_REGISTRY.md")
    dependency_graph_path = dependency_graph_path or (root / "docs" / "DEPENDENCY_GRAPH.md")
    dispatch_board_path = dispatch_board_path or (root / "docs" / "DISPATCH_BOARD.md")
    frontier_path = frontier_path or (root / "docs" / "PROOF_FRONTIER.md")

    rows = load_objects(objects_file)
    core_rows = in_core(rows)
    core_md = len(core_rows)
    theorem_rows = load_jsonl(theorems_file) if theorems_file.is_file() else []
    revision = now_iso()
    (counts, used, cap, events, dag_events, inbox, dispatch_rows,
     harness_h, projection) = _snapshot_runtime(
        root, db, jsonl_path, revision, stdout_only=stdout_only)

    inner = render_status_block(
        revision=revision,
        counts=counts,
        build_used=used,
        build_cap=cap,
        core_jsonl=len(core_rows),
        core_md=core_md,
        events=events,
        objects_n=len(rows),
        harness_h=harness_h,
        inbox=inbox,
        projection=projection,
    )
    gen = render_core_generated(core_rows, core_md, None)
    identity = core_identity_match(core_rows, gen)
    gen = render_core_generated(core_rows, core_md, identity)
    _emit_snapshot_summary(
        revision=revision, counts=counts, used=used, cap=cap, core_rows=core_rows,
        core_md=core_md, rows=rows, harness_h=harness_h, inbox=inbox,
        projection=projection, identity=identity, emit=emit)
    if stdout_only:
        emit(STATUS_BEGIN)
        sys.stdout.write(inner)
        if not inner.endswith("\n"):
            sys.stdout.write("\n")
        emit(STATUS_END)
        return 0

    _write_snapshot_reports(
        root=root, status_path=status_path, core_generated_path=core_generated_path,
        coverage_path=coverage_path, theorem_registry_path=theorem_registry_path,
        dependency_graph_path=dependency_graph_path, dispatch_board_path=dispatch_board_path,
        frontier_path=frontier_path, inner=inner, gen=gen, rows=rows,
        theorem_rows=theorem_rows, dag_events=dag_events, dispatch_rows=dispatch_rows,
        counts=counts, inbox=inbox, projection=projection,
        completed_write=completed_write, emit=emit)
    return _write_snapshot_policy_progress(
        root=root, revision=revision, counts=counts, used=used, cap=cap,
        harness_h=harness_h, projection=projection, theorem_rows=theorem_rows,
        theorems_file=theorems_file, stdout_only=stdout_only,
        completed_write=completed_write, emit=emit)
