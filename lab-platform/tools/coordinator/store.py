#!/usr/bin/env python3
"""SQLite connection, schema recovery, meta and database transaction primitives.

OWNED: connect and read-only connect, schema apply and table/column recovery,
       begin_immediate and rollback boundaries, meta defaults and access, capacity
       and stale resolution, event emission and inbox fanout, JSONL read, dedup,
       patch and runtime-state writeback, pid liveness and heavy-running counts.
FORBIDDEN: build classification, execution and coalescing policy, task lifecycle
           rules, lease issuance, literature semantics, release, CLI wiring.
"""

from __future__ import annotations

import hashlib
import re
import stat

from core import (
    ARCHITECTURE_MODE_META,
    ARCHITECTURE_SPAWN_ATTEMPTS_META,
    Any,
    BATCH_DONE_IMMEDIATE,
    CAMPAIGN_MODE_META,
    EXECUTION_MATH_POLICY_SHA256_META,
    EXECUTION_MODE_META,
    EXECUTION_TRANSITION_STATE_META,
    EXECUTION_TRANSITION_STABLE,
    EXECUTION_POLICY_SHA256_META,
    TREE_HEALTH_META,
    Callable,
    DEFAULT_PROJECTION_DEBOUNCE_S,
    DEFAULT_PROJECTION_STALE_S,
    DISPATCH_VALUES,
    EVENT_TYPES,
    FALSY_FLAGS,
    HEAVY_CLASSES,
    INBOX_EVENT_TYPES,
    Iterable,
    JSONL_NON_AUTHORITATIVE_STATES,
    JSONL_WRITEBACK_STATES,
    Optional,
    PROJECTION_DIRTY_EVENTS,
    Path,
    PolicyError,
    SCHEMA_FILE,
    SEED_WATCHES,
    Sequence,
    TASK_EXTRA_COLS,
    TRUTHY_FLAGS,
    _as_id_list,
    dumps_list,
    json,
    is_production_lease_path,
    now_iso,
    os,
    safe_run_filename,
    sqlite3,
)

import build_neg_cache as bnc
from db_meta import meta_get, meta_set
from history_schema import ensure_history_schema

from policy import (
    effective_lake_capacity,
    lake_max_from_policy,
    load_policy,
    max_active_from_policy,
    preferred_band_from_policy,
    stale_seconds_resolved,
    target_active_from_policy,
    truthy_rec,
    execution_mode,
    execution_matrix,
    math_policy_sha256,
    policy_sha256,
)


def read_governance_detail_bytes(root: Path, reference: Any, stem: str) -> bytes:
    """Bound and authenticate one plain immutable file in the cold object directory."""
    if (not isinstance(reference, dict) or set(reference) != {"path", "bytes", "sha256"}
            or type(reference["bytes"]) is not int or not 0 < reference["bytes"] <= 16 << 20
            or type(reference["sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", reference["sha256"]) is None):
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_REFERENCE")
    relative = "docs/history/governance-objects/" + stem + "-" + reference["sha256"] + ".json"
    if reference["path"] != relative:
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_SCOPE")
    path = Path(root).resolve() / relative
    if path.resolve() != path:
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_ALIAS")
    before = path.stat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & 0x400):
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_FILE")
    def identity(value):
        return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
                value.st_ctime_ns, value.st_nlink)
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(reference["bytes"] + 1)
        ended = os.fstat(stream.fileno())
    if (identity(before) != identity(opened) or identity(before) != identity(ended)
            or identity(before) != identity(path.stat())
            or len(raw) != reference["bytes"]
            or hashlib.sha256(raw).hexdigest() != reference["sha256"]):
        raise ValueError("GOVERNANCE_SUMMARY:DETAIL_CHANGED")
    return raw


def apply_schema(conn: sqlite3.Connection) -> None:
    sql = SCHEMA_FILE.read_text(encoding="utf-8")
    conn.executescript(sql)
    ensure_os_schema(conn)
    if bnc is not None:
        bnc.ensure_schema(conn)

def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})")}

def ensure_os_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS agent_slots (
          slot_id TEXT PRIMARY KEY,
          holder TEXT NOT NULL DEFAULT '',
          parent_slot_id TEXT NOT NULL DEFAULT '',
          role TEXT NOT NULL DEFAULT 'worker',
          task_id TEXT NOT NULL DEFAULT '',
          state TEXT NOT NULL DEFAULT 'HELD',
          claimed_at TEXT NOT NULL DEFAULT '',
          heartbeat TEXT NOT NULL DEFAULT '',
          note TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_events_build ON events(build_id);
        CREATE INDEX IF NOT EXISTS idx_agent_slots_state ON agent_slots(state);
        CREATE TABLE IF NOT EXISTS object_gates (
          object_id TEXT PRIMARY KEY,
          source_check INTEGER NOT NULL DEFAULT 0,
          semantic_check INTEGER NOT NULL DEFAULT 0,
          counterexample_check INTEGER NOT NULL DEFAULT 0,
          kernel INTEGER NOT NULL DEFAULT 0,
          dependency_closed INTEGER NOT NULL DEFAULT 0,
          provenance INTEGER NOT NULL DEFAULT 0,
          updated_at TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS literature_scout_admissions (
          claim_id TEXT NOT NULL,
          task_id TEXT NOT NULL,
          admitted_at TEXT NOT NULL,
          PRIMARY KEY (claim_id, task_id)
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_lit_scout_admission_task
          ON literature_scout_admissions(claim_id, task_id);
        CREATE INDEX IF NOT EXISTS idx_lit_scout_admission_claim
          ON literature_scout_admissions(claim_id, admitted_at, task_id);
        CREATE TABLE IF NOT EXISTS worker_leases (
          lease_id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL,
          run_id TEXT NOT NULL,
          worker_id TEXT NOT NULL,
          lease_token_sha256 TEXT NOT NULL,
          state TEXT NOT NULL DEFAULT 'ACTIVE',
          issued_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          last_heartbeat TEXT NOT NULL DEFAULT '',
          invalidated_at TEXT NOT NULL DEFAULT '',
          invalidation_reason TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_worker_leases_task ON worker_leases(task_id, state);
        CREATE INDEX IF NOT EXISTS idx_worker_leases_run ON worker_leases(run_id, state);
        CREATE TABLE IF NOT EXISTS build_request_ingestions (
          request_id TEXT PRIMARY KEY,
          request_sha256 TEXT NOT NULL,
          request_path TEXT NOT NULL,
          build_id TEXT NOT NULL,
          ingested_at TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'INGESTED'
        );
        CREATE INDEX IF NOT EXISTS idx_build_request_ingestions_build ON build_request_ingestions(build_id);
        """
    )
    have = table_columns(conn, "tasks")
    for name, decl in TASK_EXTRA_COLS:
        if name not in have:
            conn.execute(f"ALTER TABLE tasks ADD COLUMN {name} {decl}")
    bcols = table_columns(conn, "builds")
    if "dispatch_value" not in bcols:
        conn.execute(
            "ALTER TABLE builds ADD COLUMN dispatch_value TEXT NOT NULL DEFAULT ''"
        )
    if "weight" not in bcols:
        conn.execute("ALTER TABLE builds ADD COLUMN weight TEXT NOT NULL DEFAULT 'LIGHT'")
    if "content_key" not in bcols:
        conn.execute("ALTER TABLE builds ADD COLUMN content_key TEXT NOT NULL DEFAULT ''")
    if "content_fingerprint" not in bcols:
        conn.execute(
            "ALTER TABLE builds ADD COLUMN content_fingerprint TEXT NOT NULL DEFAULT ''"
        )
    if "plane" not in bcols:
        conn.execute("ALTER TABLE builds ADD COLUMN plane TEXT NOT NULL DEFAULT 'BUILD'")
    build_extra = (
        ("command_origin", "TEXT NOT NULL DEFAULT 'MAIN_CANONICAL_BUILDER'"),
        ("build_kind", "TEXT NOT NULL DEFAULT ''"),
        ("validated_target", "TEXT NOT NULL DEFAULT ''"),
        ("command_template_version", "TEXT NOT NULL DEFAULT ''"),
        ("source_request_id", "TEXT NOT NULL DEFAULT ''"),
        ("source_request_sha256", "TEXT NOT NULL DEFAULT ''"),
        ("source_fingerprint", "TEXT NOT NULL DEFAULT ''"),
        ("request_path", "TEXT NOT NULL DEFAULT ''"),
        ("worker_id", "TEXT NOT NULL DEFAULT ''"),
        ("lease_id", "TEXT NOT NULL DEFAULT ''"),
        ("expected_artifact", "TEXT NOT NULL DEFAULT ''"),
        ("provenance_status", "TEXT NOT NULL DEFAULT ''"),
        ("resource_class", "TEXT NOT NULL DEFAULT ''"),
        ("policy_version", "TEXT NOT NULL DEFAULT ''"),
        ("scheduling_policy", "TEXT NOT NULL DEFAULT ''"),
        ("intent_key", "TEXT NOT NULL DEFAULT ''"),
        ("historical_predecessor_id", "TEXT NOT NULL DEFAULT ''"),
        ("revalidation_reason", "TEXT NOT NULL DEFAULT ''"),
        ("trigger_type", "TEXT NOT NULL DEFAULT ''"),
        ("checkpoint_ref", "TEXT NOT NULL DEFAULT ''"),
        ("admission_status", "TEXT NOT NULL DEFAULT 'ACCEPTED'"),
        ("refusal_reason", "TEXT NOT NULL DEFAULT ''"),
    )
    for name, decl in build_extra:
        if name not in bcols:
            conn.execute(f"ALTER TABLE builds ADD COLUMN {name} {decl}")
    gcols = table_columns(conn, "object_gates")
    if "unverified_legacy" not in gcols:
        conn.execute(
            "ALTER TABLE object_gates ADD COLUMN unverified_legacy INTEGER NOT NULL DEFAULT 0"
        )
    if "note" not in gcols:
        conn.execute(
            "ALTER TABLE object_gates ADD COLUMN note TEXT NOT NULL DEFAULT ''"
        )
    ensure_history_schema(conn)

def connect(db_path: Path, root: Optional[Path] = None) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=60.0)
    conn.row_factory = sqlite3.Row
    conn.isolation_level = None  # manual transactions; BEGIN IMMEDIATE is real
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=60000")
    conn.execute("PRAGMA foreign_keys=ON")
    apply_schema(conn)
    if root is not None:
        ensure_meta_defaults(conn, root)
    return conn

def connect_read_only(db_path: Path) -> sqlite3.Connection:
    """Open an existing coordinator DB without schema/meta/object-gate writes."""
    db_path = Path(db_path).resolve()
    if not db_path.is_file():
        raise FileNotFoundError(db_path)
    conn = sqlite3.connect(
        f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=60.0
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA busy_timeout=60000")
    return conn

def begin_immediate(conn: sqlite3.Connection) -> None:
    conn.execute("BEGIN IMMEDIATE")

def rollback(conn: sqlite3.Connection) -> None:
    try:
        conn.execute("ROLLBACK")
    except sqlite3.Error:
        pass

def parse_watch_tags(rec: dict[str, Any]) -> list[str]:
    raw = rec.get("watch")
    if raw is None:
        raw = rec.get("watches")
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        tag = str(item or "").strip()
        if not tag:
            continue
        key = tag.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(tag)
    return out

def derived_event_tags(task_id: str, object_id: str, payload: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    seen: set[str] = set()

    def add(tag: str) -> None:
        t = str(tag or "").strip()
        if not t:
            return
        key = t.casefold()
        if key in seen:
            return
        seen.add(key)
        tags.append(t)

    for item in payload.get("tags") or []:
        add(str(item))
    for item in parse_watch_tags(payload):
        add(item)
    add(object_id)
    blob = f"{task_id} {object_id} {payload.get('target') or ''}".upper()
    if "AUTM2" in blob or "AUT-M2" in blob or "METACYC.AUT" in blob or "METACYCAUT" in blob:
        add("MetaCyc.Aut")
        add("AutM2")
    if "LEMMA38" in blob or "LEMMA-38" in blob or "L3.8" in blob or "THESIS-L3.8" in blob:
        add("Lemma38")
        add("THESIS-L3.8")
    if "Q07" in blob or "DNEP" in blob:
        add("Q07")
    return tags

def upsert_watch(
    conn: sqlite3.Connection,
    *,
    tag: str,
    owner_task_id: str = "",
    owner_run_id: str = "",
) -> None:
    tag = str(tag or "").strip()
    if not tag:
        return
    conn.execute(
        "INSERT INTO watches(owner_run_id, owner_task_id, tag, created_at) VALUES(?,?,?,?) "
        "ON CONFLICT(owner_run_id, owner_task_id, tag) DO NOTHING",
        (owner_run_id or "", owner_task_id or "", tag, now_iso()),
    )

def ingest_task_watches(conn: sqlite3.Connection, rec: dict[str, Any]) -> None:
    tid = str(rec.get("task_id") or "")
    if not tid:
        return
    run_id = str(rec.get("owner_run_id") or "")
    for tag in parse_watch_tags(rec):
        upsert_watch(conn, tag=tag, owner_task_id=tid, owner_run_id=run_id)

def ensure_watch_seeds(conn: sqlite3.Connection) -> None:
    for task_id, tag in SEED_WATCHES:
        upsert_watch(conn, tag=tag, owner_task_id=task_id, owner_run_id="")

def mirror_event_jsonl(root: Path, rec: dict[str, Any]) -> None:
    """Write an optional debug mirror; SQLite remains the event authority."""
    if os.environ.get("COORD_EVENT_JSONL_MIRROR", "").strip() != "1":
        return
    run_id = str(rec.get("run_id") or "")
    if not run_id:
        return
    path = root / ".coord" / "events" / f"{safe_run_filename(run_id)}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(rec, ensure_ascii=False)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")

def fanout_inbox(
    conn: sqlite3.Connection,
    *,
    event_id: int,
    event_type: str,
    tags: Sequence[str],
) -> int:
    if event_type not in INBOX_EVENT_TYPES or not tags:
        return 0
    watches = list(conn.execute("SELECT owner_run_id, owner_task_id, tag FROM watches"))
    if not watches:
        return 0
    wanted = {t.casefold(): t for t in tags}
    n = 0
    ts = now_iso()
    for row in watches:
        key = str(row["tag"] or "").casefold()
        if key not in wanted:
            continue
        conn.execute(
            "INSERT INTO inbox(ts, owner_run_id, owner_task_id, event_id, event_type, tag, acked) "
            "VALUES(?,?,?,?,?,?,0) "
            "ON CONFLICT(event_id, owner_run_id, owner_task_id, tag) DO NOTHING",
            (
                ts,
                row["owner_run_id"] or "",
                row["owner_task_id"] or "",
                int(event_id),
                event_type,
                row["tag"] or wanted[key],
            ),
        )
        n += 1
    return n

def bounded_event_json(value: Any) -> str:
    """Bound new governance/event receipts; historical evidence is not rewritten."""
    text = json.dumps(value, ensure_ascii=False)
    if len(text.encode("utf-8")) >= 30_000:
        raise ValueError("EVENT_RECEIPT_REQUIRES_LESS_THAN_30000_BYTES")
    return text


def emit_event(
    conn: sqlite3.Connection,
    event_type: str,
    *,
    task_id: str = "",
    run_id: str = "",
    build_id: str = "",
    agent: str = "",
    object_id: str = "",
    payload: Optional[dict[str, Any]] = None,
    root: Optional[Path] = None,
) -> int:
    """Append to sqlite events. Caller must already be in a write txn (or autocommit)."""
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown event_type {event_type}")
    payload = payload or {}
    ts = now_iso()
    tags = derived_event_tags(task_id or "", object_id or "", payload)
    # Check the whole emitted envelope before any INSERT/fanout side effect.
    bounded_event_json({"event_id": (1 << 63) - 1, "ts": ts, "event_type": event_type,
        "task_id": task_id or "", "run_id": run_id or "", "build_id": build_id or "",
        "agent": agent or "", "object_id": object_id or "", "payload": payload, "tags": tags})
    cur = conn.execute(
        "INSERT INTO events(ts, event_type, task_id, run_id, build_id, agent, object_id, payload) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (
            ts,
            event_type,
            task_id or "",
            run_id or "",
            build_id or "",
            agent or "",
            object_id or "",
            bounded_event_json(payload),
        ),
    )
    event_id = int(cur.lastrowid or 0)
    if event_type in INBOX_EVENT_TYPES:
        fanout_inbox(conn, event_id=event_id, event_type=event_type, tags=tags)
    if event_type in PROJECTION_DIRTY_EVENTS:
        mark_projection_dirty(conn, event_type=event_type, payload=payload, ts=ts)
    if root is not None and event_id:
        mirror_event_jsonl(
            root,
            {
                "event_id": event_id,
                "ts": ts,
                "event_type": event_type,
                "task_id": task_id or "",
                "run_id": run_id or "",
                "build_id": build_id or "",
                "agent": agent or "",
                "object_id": object_id or "",
                "payload": payload,
                "tags": tags,
            },
        )
    return event_id

def ensure_meta_defaults(conn: sqlite3.Connection, root: Path) -> None:
    policy = load_policy(root)
    mode_matrix = execution_matrix(policy)
    meta_set(conn, "capacity", str(effective_lake_capacity(root, conn)))
    meta_set(conn, "lake_max", str(lake_max_from_policy(policy)))
    if not meta_get(conn, "stale_seconds"):
        meta_set(conn, "stale_seconds", str(stale_seconds_resolved(policy)))
    meta_set(conn, "max_active", str(mode_matrix["MAX_ACTIVE_WORKERS"]))
    meta_set(conn, "max_running", str(mode_matrix["MAX_ACTIVE_WORKERS"]))
    meta_set(conn, "target_active", str(mode_matrix["TARGET_ACTIVE_WORKERS"]))
    lo, hi = preferred_band_from_policy(policy)
    meta_set(conn, "preferred_band", f"{lo}..{hi}")
    meta_set(conn, "telemetry_only", "1")
    transition = str(meta_get(conn, EXECUTION_TRANSITION_STATE_META, "") or "").upper()
    if transition in {"", EXECUTION_TRANSITION_STABLE}:
        stored_mode = str(meta_get(conn, EXECUTION_MODE_META, "") or "").strip().upper()
        canonical_mode = execution_mode(policy)
        if stored_mode and stored_mode != canonical_mode:
            raise PolicyError(
                "EXECUTION_MODE_PROJECTION_DRIFT="
                f"runtime:{stored_mode},canonical:{canonical_mode}; use coord.py execution-mode"
            )
        meta_set(conn, EXECUTION_MODE_META, canonical_mode)
        meta_set(conn, EXECUTION_POLICY_SHA256_META, policy_sha256(root))
        meta_set(conn, EXECUTION_MATH_POLICY_SHA256_META, math_policy_sha256(policy))
    if not transition:
        meta_set(conn, EXECUTION_TRANSITION_STATE_META, EXECUTION_TRANSITION_STABLE)
    if not meta_get(conn, TREE_HEALTH_META):
        meta_set(conn, TREE_HEALTH_META, "UNKNOWN")
    meta_set(conn, CAMPAIGN_MODE_META, policy.get("CAMPAIGN_MODE", "NORMAL"))
    if not meta_get(conn, ARCHITECTURE_SPAWN_ATTEMPTS_META):
        meta_set(conn, ARCHITECTURE_SPAWN_ATTEMPTS_META, "0")
    if not meta_get(conn, "full_waiting"):
        meta_set(conn, "full_waiting", "0")
    if not meta_get(conn, "schema_version"):
        meta_set(conn, "schema_version", "3")
    elif meta_get(conn, "schema_version") in {"1", "2"}:
        meta_set(conn, "schema_version", "3")
    ensure_watch_seeds(conn)

def get_capacity(conn: sqlite3.Connection, root: Path) -> int:
    return effective_lake_capacity(root, conn)

def tokens_used(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COALESCE(SUM(tokens), 0) AS n FROM builds WHERE state='RUNNING'"
    ).fetchone()
    return int(row["n"] or 0)

def production_lease_count(conn: sqlite3.Connection) -> int:
    n = 0
    for row in conn.execute("SELECT path FROM leases WHERE exclusive=1"):
        if is_production_lease_path(row["path"]):
            n += 1
    return n

def get_stale_seconds(conn: sqlite3.Connection, root: Path) -> int:
    return stale_seconds_resolved(load_policy(root), meta_get(conn, "stale_seconds") or None)

def projection_debounce_s() -> float:
    raw = (os.environ.get("COORD_PROJECTION_DEBOUNCE_S") or "").strip()
    if not raw:
        return DEFAULT_PROJECTION_DEBOUNCE_S
    try:
        v = float(raw)
    except ValueError:
        return DEFAULT_PROJECTION_DEBOUNCE_S
    if v <= 0:
        return 0.0
    return max(30.0, min(60.0, v))

def projection_stale_s() -> int:
    raw = (os.environ.get("COORD_PROJECTION_STALE_S") or "").strip()
    if not raw:
        return DEFAULT_PROJECTION_STALE_S
    try:
        return max(1, int(raw))
    except ValueError:
        return DEFAULT_PROJECTION_STALE_S

def auto_snapshot_enabled(root: Path, db: Path) -> bool:
    raw = (os.environ.get("COORD_AUTO_SNAPSHOT") or "").strip().upper()
    if raw in FALSY_FLAGS:
        return False
    if raw in TRUTHY_FLAGS:
        return True
    try:
        return Path(db).resolve() == (Path(root) / ".coord" / "state.sqlite").resolve()
    except OSError:
        return False

def mark_projection_dirty(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    payload: Optional[dict[str, Any]],
    ts: str,
) -> bool:
    """Record that Markdown projections lag sqlite. Returns True if refresh should be immediate."""
    payload = payload or {}
    meta_set(conn, "last_machine_event", ts)
    meta_set(conn, "last_machine_event_type", event_type)
    immediate = False
    if event_type == "OBJECT_UPSERT":
        immediate = True
    elif event_type in {"BUILD_PASS", "BUILD_FAIL"}:
        cls = str(payload.get("class") or "").upper()
        if cls in {"B2", "B3"}:
            immediate = True
    elif event_type == "TASK_DONE":
        n = int(meta_get(conn, "done_since_snapshot", "0") or "0") + 1
        meta_set(conn, "done_since_snapshot", str(n))
        if n >= BATCH_DONE_IMMEDIATE:
            immediate = True
    meta_set(conn, "projection_dirty", "1")
    meta_set(conn, "projection_dirty_since", ts)
    if immediate:
        meta_set(conn, "projection_force_immediate", "1")
    return immediate

def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        if os.name == "nt":
            import ctypes

            k32 = ctypes.windll.kernel32
            handle = k32.OpenProcess(0x100000, False, int(pid))  # SYNCHRONIZE
            if handle:
                k32.CloseHandle(handle)
                return True
            return False
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False
    except Exception:
        return False


def class_cost(cls: str, cap: int) -> int:
    """Token cost. B2 is 1 + heavy-exclusive (enforced in can_grant_build)."""
    c = cls.upper()
    if c == "B0":
        return 0
    if c == "B1":
        return 1
    if c == "B2":
        return 1
    if c == "B3":
        return max(1, cap)
    raise ValueError(f"unknown build class {cls}")

def heavy_running_count(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM builds WHERE state='RUNNING' AND class IN ('B2','B3')"
    ).fetchone()
    return int(row["n"] or 0)

def can_grant_build(conn: sqlite3.Connection, cls: str, cap: int) -> bool:
    """Two B1 OK. One heavy + one B1 OK. Two heavies forbidden. B3 exclusive full."""
    c = cls.upper()
    used = tokens_used(conn)
    cost = class_cost(c, cap)
    full_waiting = meta_get(conn, "full_waiting", "0") == "1"
    if c == "B3":
        non_b3 = conn.execute(
            "SELECT COUNT(*) AS n FROM builds WHERE state='RUNNING' AND class!='B3'"
        ).fetchone()["n"]
        prod = production_lease_count(conn)
        b3_running = conn.execute(
            "SELECT COUNT(*) AS n FROM builds WHERE state='RUNNING' AND class='B3'"
        ).fetchone()["n"]
        return bool(non_b3 == 0 and used == 0 and prod == 0 and b3_running == 0)
    if full_waiting:
        return False
    if used + cost > cap:
        return False
    if c in HEAVY_CLASSES:
        return heavy_running_count(conn) == 0
    return True

def read_jsonl_records(path: Path) -> list[dict[str, Any]]:
    recs: list[dict[str, Any]] = []
    if not path.is_file():
        return recs
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        recs.append(json.loads(s))
    return recs


def jsonl_duplicate_task_ids(path: Path) -> tuple[int, list[str]]:
    """Return duplicate-count and duplicate task ids in first-seen order."""
    counts: dict[str, int] = {}
    order: list[str] = []
    records = 0
    for rec in read_jsonl_records(path):
        task_id = str(rec.get("task_id") or "").strip()
        if not task_id:
            continue
        records += 1
        if task_id not in counts:
            order.append(task_id)
            counts[task_id] = 0
        counts[task_id] += 1
    return records - len(counts), [
        task_id for task_id in order if counts[task_id] > 1
    ]


def dedup_tasks_jsonl(path: Path) -> int:
    """Keep the last canonical task record while preserving comments/blanks."""
    if not path.is_file():
        return 0
    raw_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    last_index: dict[str, int] = {}
    parsed: list[tuple[int, Optional[str], str, str]] = []
    for index, line in enumerate(raw_lines):
        raw, ending = _split_line_ending(line)
        text = raw.strip()
        task_id: Optional[str] = None
        if text and not text.startswith("#"):
            try:
                rec = json.loads(text)
            except json.JSONDecodeError:
                rec = None
            if isinstance(rec, dict):
                task_id = str(rec.get("task_id") or "").strip() or None
                if task_id:
                    last_index[task_id] = index
        parsed.append((index, task_id, raw, ending if ending else "\n"))
    kept: list[str] = []
    dropped = 0
    for index, task_id, raw, ending in parsed:
        if task_id and last_index.get(task_id) != index:
            dropped += 1
            continue
        kept.append(raw + (ending if ending else "\n"))
    if dropped:
        tmp = path.with_name(path.name + ".dedup.tmp")
        tmp.write_text("".join(kept), encoding="utf-8", newline="")
        os.replace(str(tmp), str(path))
    return dropped

def _split_line_ending(line: str) -> tuple[str, str]:
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n"):
        return line[:-1], "\n"
    return line, ""

def should_writeback_state(jsonl_state: str, sqlite_state: str, *, force: bool = False) -> bool:
    if force:
        return jsonl_state != sqlite_state
    if sqlite_state in JSONL_WRITEBACK_STATES:
        return jsonl_state != sqlite_state
    if sqlite_state == "READY" and jsonl_state in JSONL_NON_AUTHORITATIVE_STATES:
        return True
    return False

def sqlite_jsonl_patches(
    conn: sqlite3.Connection,
    *,
    only_ids: Optional[Iterable[str]] = None,
    include_promotion: bool = False,
    include_literature: bool = False,
    force: bool = False,
) -> dict[str, dict[str, Any]]:
    """Build per-task_id field patches from sqlite. Never keys by route_key."""
    wanted: Optional[set[str]] = set(only_ids) if only_ids is not None else None
    patches: dict[str, dict[str, Any]] = {}
    for row in conn.execute(
        "SELECT task_id, state, promotion_candidate, literature_action, blocker FROM tasks"
    ):
        tid = row["task_id"]
        if wanted is not None and tid not in wanted:
            continue
        patch: dict[str, Any] = {"state": row["state"] or ""}
        if include_promotion:
            patch["promotion_candidate"] = row["promotion_candidate"] or ""
        if include_literature:
            patch["literature_action"] = row["literature_action"] or ""
            patch["blocker"] = row["blocker"] or ""
        elif force:
            patch["blocker"] = row["blocker"] or ""
        elif str(row["state"] or "") == "FROZEN" and str(
            row["blocker"] or ""
        ).startswith("FROZEN_BY_ARCH_REPAIR"):
            # Architecture freeze is a visible plan-state transition, not a
            # literature-only runtime mirror; preserve its blocker in JSONL.
            patch["blocker"] = row["blocker"] or ""
        if force:
            patch["_force"] = True
        patches[tid] = patch
    return patches

def _rewrite_jsonl_records(
    jsonl_path: Path,
    tmp_suffix: str,
    on_record: Callable[[dict[str, Any]], Optional[dict[str, Any]]],
) -> int:
    """Stream jsonl to a temp file. Comments + JSON records only.

    Drops empty padding. Never preallocates a 32768-line (1<<15) page, never
    emits blank holes, never materializes a 44M-line rewrite in RAM.
    on_record(rec) returns a replacement dict, or None to keep the line.
    """
    if not jsonl_path.is_file():
        return 0
    tmp = jsonl_path.with_name(jsonl_path.name + tmp_suffix)
    changed = 0
    dropped_blank = 0
    try:
        with jsonl_path.open("r", encoding="utf-8", newline="") as src, tmp.open(
            "w", encoding="utf-8", newline=""
        ) as dst:
            for line in src:
                raw, nl = _split_line_ending(line)
                s = raw.strip()
                if not s:
                    dropped_blank += 1
                    continue
                ending = nl if nl else "\n"
                if s.startswith("#"):
                    dst.write(raw + ending)
                    continue
                try:
                    rec = json.loads(s)
                except json.JSONDecodeError:
                    dst.write(raw + ending)
                    continue
                if not isinstance(rec, dict):
                    dst.write(raw + ending)
                    continue
                new_rec = on_record(rec)
                if new_rec is None:
                    dst.write(raw + ending)
                    continue
                dumped = json.dumps(new_rec, ensure_ascii=False, separators=(",", ":"))
                dst.write(dumped + ending)
                changed += 1
        if not changed and not dropped_blank:
            tmp.unlink(missing_ok=True)
            return 0
        os.replace(str(tmp), str(jsonl_path))
        return changed
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

def apply_jsonl_patches(jsonl_path: Path, patches: dict[str, dict[str, Any]]) -> int:
    """Point-edit matching jsonl lines. Keep comments and JSON records only.

    Drops empty padding (the 32768-line hole form). Does not reorder records.
    Same task_id only (GATE/XV twins with another primary key are not patched).
    """
    if not jsonl_path.is_file() or not patches:
        return 0

    def on_record(rec: dict[str, Any]) -> Optional[dict[str, Any]]:
        tid = rec.get("task_id")
        patch = patches.get(tid) if isinstance(tid, str) else None
        if not patch:
            return None
        force = bool(patch.get("_force"))
        new_rec = dict(rec)
        dirty = False
        new_state = patch.get("state")
        if isinstance(new_state, str) and should_writeback_state(
            str(new_rec.get("state") or ""), new_state, force=force
        ):
            new_rec["state"] = new_state
            if "status" in new_rec:
                new_rec["status"] = new_state
            dirty = True
        if "promotion_candidate" in patch:
            promo = patch["promotion_candidate"]
            if new_rec.get("promotion_candidate") != promo:
                new_rec["promotion_candidate"] = promo
                dirty = True
        if "literature_action" in patch:
            action = str(patch["literature_action"] or "")
            if str(new_rec.get("literature_action") or "") != action:
                new_rec["literature_action"] = action
                dirty = True
        if "blocker" in patch:
            blocker = str(patch["blocker"] or "")
            if str(new_rec.get("blocker") or "") != blocker:
                new_rec["blocker"] = blocker
                dirty = True
        return new_rec if dirty else None

    return _rewrite_jsonl_records(jsonl_path, ".writeback.tmp", on_record)

def writeback_runtime_states_to_jsonl(
    conn: sqlite3.Connection,
    jsonl_path: Path,
    *,
    only_ids: Optional[Iterable[str]] = None,
    include_promotion: bool = False,
    include_literature: bool = False,
    force: bool = False,
) -> int:
    """sqlite is runtime authority. Write protected states back onto jsonl PKs."""
    patches = sqlite_jsonl_patches(
        conn,
        only_ids=only_ids,
        include_promotion=include_promotion,
        include_literature=include_literature,
        force=force,
    )
    extra, _dups = jsonl_duplicate_task_ids(jsonl_path)
    if extra:
        # Fail-closed: never write back onto a duplicate-key jsonl.
        dedup_tasks_jsonl(jsonl_path)
    return apply_jsonl_patches(jsonl_path, patches)

def rec_to_row(rec: dict[str, Any]) -> dict[str, Any]:
    value = str(rec.get("dispatch_value") or "").strip().upper()
    if value not in DISPATCH_VALUES:
        value = ""
    state = str(rec.get("state", "READY") or "READY")
    if state == "WAIT_BUILD":
        raise ValueError("OBSOLETE_RESEARCH_WAIT_BUILD_REFUSED")
    return {
        "task_id": rec.get("task_id", ""),
        "parent_id": rec.get("parent_id", "") or "",
        "lane": rec.get("lane", "") or "",
        "target": rec.get("target", "") or "",
        "state": state,
        "priority": int(rec.get("priority", 5) or 5),
        "route_key": rec.get("route_key", "") or "",
        "depends_on": dumps_list(rec.get("depends_on") or []),
        "blocker": rec.get("blocker", "") or "",
        "reopen_token": rec.get("reopen_token", "") or "",
        "read_set": dumps_list(rec.get("read_set") or []),
        "write_set": dumps_list(rec.get("write_set") or []),
        "deliverable": rec.get("deliverable", "") or "",
        "acceptance": rec.get("acceptance_condition", rec.get("acceptance", "")) or "",
        "owner_run_id": rec.get("owner_run_id", "") or "",
        "claimed_at": rec.get("claimed_at", "") or "",
        "heartbeat": rec.get("heartbeat", "") or "",
        "build_class": rec.get("build_class", "B1") or "B1",
        "promotion_candidate": rec.get("promotion_candidate", "NO") or "NO",
        "next_on_success": rec.get("next_on_success", "") or "",
        "next_on_failure": rec.get("next_on_failure", "") or "",
        "session_label": rec.get("session_label", "") or "",
        "jsonl_raw": json.dumps(rec, ensure_ascii=False),
        "theorem_id": rec.get("theorem_id", "") or "",
        "route_id": rec.get("route_id", "") or "",
        "hypothesis_slice": rec.get("hypothesis_slice", "") or "",
        "task_class": rec.get("task_class", "") or "",
        "expected_artifact": rec.get("expected_artifact", rec.get("deliverable", "")) or "",
        "novelty_key": rec.get("novelty_key", "") or "",
        "downstream_bearing": rec.get("downstream_bearing", "") or "",
        "independent_verification": 1 if truthy_rec(rec, "independent_verification") else 0,
        "dispatch_value": value,
        "build_depends_on": dumps_list(_as_id_list(rec.get("build_depends_on"))),
        "literature_claim_id": rec.get("literature_claim_id", "") or "",
        "literature_action": str(rec.get("literature_action", "") or "").strip().upper(),
        "literature_route_ids": dumps_list(_as_id_list(
            rec.get("literature_route_ids", rec.get("proof_route_ids"))
        )),
        "requires_proof_route": (
            1 if truthy_rec(rec, "requires_proof_route") else
            0 if str(rec.get("requires_proof_route", "")).strip().upper() in FALSY_FLAGS else -1
        ),
        "owner_role": str(rec.get("owner_role", "") or "").strip().upper(),
        "value_basis": str(rec.get("value_basis", "") or "").strip().upper(),
        "value_ref": str(rec.get("value_ref", "") or "").strip(),
    }
