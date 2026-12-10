#!/usr/bin/env python3
"""Coordinator toml parsing, policy flags and Lake/worker capacity policy.

OWNED: toml load and flatten, policy_flag and truthiness, Lake maximum and target
       capacity, worker cap including the runtime harness cap, stale and build timeout
       resolution, refill threshold, memory and host-critical admission signals.
FORBIDDEN: SQLite connections, schema and domain-table writes, release FSM,
           projection and evidence generation, task transitions, CLI wiring.
"""

from __future__ import annotations

import hashlib
import json
import re

from core import (
    ARCHITECTURE_MODE_META,
    ARCHITECTURE_TASK_CLASSES,
    AUTM2_FIBRE_RE,
    Any,
    BAND_RE,
    age_seconds,
    parse_iso,
    DEFAULT_AMBER_AVAILABLE_PCT,
    DEFAULT_BAND_HI,
    DEFAULT_BAND_LO,
    DEFAULT_BUILD_TIMEOUT_S,
    DEFAULT_CAPACITY,
    DEFAULT_CRITICAL_AVAILABLE_PCT,
    DEFAULT_GREEN_AVAILABLE_PCT,
    DEFAULT_LIT_UNKNOWN_SCOUT_LIMIT,
    DEFAULT_MAX_ACTIVE,
    DEFAULT_REFILL_THRESHOLD,
    DEFAULT_ROOT_RESERVE,
    DEFAULT_SCOUT_FRACTION,
    DEFAULT_STALE_SECONDS,
    DEFAULT_TARGET_ACTIVE,
    EXECUTION_MODE_META,
    EXECUTION_MODES,
    EXECUTION_TRANSITION_STABLE,
    FALSY_FLAGS,
    LAKE_HARD_MAX,
    LEADING_INT_RE,
    MEMORY_LABELS,
    Optional,
    Path,
    PolicyError,
    RUNTIME_WORKER_CAP_META,
    TRUTHY_FLAGS,
    argparse,
    now_iso,
    os,
    sqlite3,
    tomllib,
)

from db_meta import meta_get, meta_set


def leading_int(raw: str) -> Optional[int]:
    if not raw:
        return None
    token = raw.replace(",", " ").split()[0]
    m = LEADING_INT_RE.match(token)
    if not m:
        return None
    return int(m.group(0))

def band_pair(raw: str) -> Optional[tuple[int, int]]:
    m = BAND_RE.search(raw or "")
    if not m:
        return None
    lo, hi = int(m.group(1)), int(m.group(2))
    if lo > hi:
        lo, hi = hi, lo
    return lo, hi

def policy_int(policy: dict[str, str], key: str, default: int) -> int:
    raw = policy.get(key, "")
    n = leading_int(raw)
    if n is None:
        return default
    return n

def coordinator_toml_path(root: Path) -> Path:
    return root / "config" / "coordinator.toml"

def flatten_toml(data: Any) -> dict[str, str]:
    """Inner keys only. Duplicate inner keys with disagreeing ints → PolicyError."""
    out: dict[str, str] = {}
    conflicts: list[str] = []

    def walk(obj: Any) -> None:
        if not isinstance(obj, dict):
            return
        for key, val in obj.items():
            if isinstance(val, dict):
                walk(val)
                continue
            k = str(key)
            if isinstance(val, bool):
                rendered = "TRUE" if val else "FALSE"
            else:
                rendered = str(val)
            if k in out and out[k] != rendered:
                old_n, new_n = leading_int(out[k]), leading_int(rendered)
                if old_n is not None and new_n is not None and old_n != new_n:
                    conflicts.append(f"{k}: {out[k]} vs {rendered}")
                elif out[k].upper() != rendered.upper():
                    conflicts.append(f"{k}: {out[k]} vs {rendered}")
            else:
                out[k] = rendered

    walk(data)
    if conflicts:
        raise PolicyError(
            "coordinator.toml conflict (refusing last-wins):\n" + "\n".join(conflicts)
        )
    return out

def load_toml_policy(path: Path) -> dict[str, str]:
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    out = flatten_toml(data)
    if "ARCHITECTURE_REPAIR" in out:
        raise PolicyError(
            "ACTIVE_LEGACY_POLICY_REFUSED=ARCHITECTURE_REPAIR; use EXECUTION_MODE"
        )
    derived = sorted(DERIVED_EXECUTION_KEYS.intersection(out))
    if derived:
        raise PolicyError(
            "DERIVED_EXECUTION_POLICY_KEY_REFUSED=" + ",".join(derived)
        )
    execution_mode(out)
    nmax = leading_int(out.get("LAKE_MAX_CAPACITY", str(DEFAULT_CAPACITY)))
    if nmax is not None and nmax > LAKE_HARD_MAX:
        raise PolicyError(
            f"LAKE_MAX_CAPACITY={nmax} exceeds hard max {LAKE_HARD_MAX} (never 3+)"
        )
    lit_limit = leading_int(out.get("LIT_UNKNOWN_SCOUT_LIMIT", ""))
    if lit_limit is not None and not 1 <= lit_limit <= 2:
        raise PolicyError(
            f"LIT_UNKNOWN_SCOUT_LIMIT={lit_limit} outside immutable range 1..2"
        )
    return out

def load_policy(root: Path) -> dict[str, str]:
    """Live ints from config/coordinator.toml. Markdown is a generated projection."""
    toml_path = coordinator_toml_path(root)
    if toml_path.is_file():
        return load_toml_policy(toml_path)
    return {}


MATH_POLICY_KEYS = (
    "CAMPAIGN_MODE",
    "MATH_ADVANCE",
    "NEW_THEOREM_EXPLORATION",
    "NEW_SOURCE_FRONTIER_ADVANCE",
    "NEW_RESEARCH_FRONTIER_ADVANCE",
)

DERIVED_EXECUTION_KEYS = frozenset({
    "ROOT_INLINE_EXECUTION",
    "CHILD_SPAWN_ENABLED",
    "PARALLELISM_EXPECTED",
    "AGGRESSIVE_PARALLELISM",
})


def execution_mode(policy: dict[str, str]) -> str:
    """Return the one persisted execution mode; never infer it from a cap."""
    raw = str(policy.get("EXECUTION_MODE", "SINGLE") or "").strip().upper()
    if raw not in EXECUTION_MODES:
        raise PolicyError(
            f"EXECUTION_MODE_INVALID={raw or '<empty>'}; expected SINGLE or THUNDER"
        )
    return raw


def execution_matrix(policy: dict[str, str]) -> dict[str, Any]:
    """Pure mode projection.  Mathematical policy values are not changed here."""
    mode = execution_mode(policy)
    thunder = mode == "THUNDER"
    lake_max = lake_max_from_policy(policy)
    return {
        "EXECUTION_MODE": mode,
        "ROOT_INLINE_EXECUTION": not thunder,
        "CHILD_SPAWN_ENABLED": thunder,
        "AGGRESSIVE_PARALLELISM": thunder,
        "PARALLELISM_EXPECTED": thunder,
        "MAX_ACTIVE_WORKERS": max_active_from_policy(policy) if thunder else 0,
        "TARGET_ACTIVE_WORKERS": target_active_from_policy(policy) if thunder else 0,
        "CHILD_WORKERS_EXPECTED": thunder,
        "LAKE_SERIAL": (not thunder) or lake_max <= 1,
        "LAKE_GREEN_CAPACITY": min(lake_max, 1 if not thunder else 2),
        "LAKE_AMBER_CAPACITY": min(lake_max, 1),
        "LAKE_NEVER_CAPACITY": 0,
    }


def policy_sha256(root: Path) -> str:
    path = coordinator_toml_path(root)
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "missing"


def performance_mode_policy(raw: bytes) -> dict[str, Any]:
    """Bind one literal scheduler mode while preserving every other policy byte."""
    if type(raw) is not bytes:
        raise ValueError("CURRENT_MODE_POLICY_BYTES")
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise ValueError("CURRENT_MODE_POLICY_PARSE") from exc
    occurrences = []
    pending = [((), document)]
    while pending:
        path, value = pending.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                child_path = (*path, key)
                if key.strip().upper() == "EXECUTION_MODE":
                    occurrences.append(child_path)
                pending.append((child_path, child))
        elif isinstance(value, list):
            pending.extend(((*path, index), child) for index, child in enumerate(value))
    if occurrences != [("scheduler", "EXECUTION_MODE")]:
        raise ValueError("CURRENT_MODE_POLICY_UNIQUE_SCHEDULER")
    mode = document["scheduler"]["EXECUTION_MODE"]
    if type(mode) is not str or mode not in ("SINGLE", "THUNDER"):
        raise ValueError("CURRENT_MODE_POLICY_VALUE")
    matches = list(re.finditer(
        rb"(?m)^[ \t]*EXECUTION_MODE[ \t]*=[ \t]*(['\"])(SINGLE|THUNDER)\1[ \t]*(?:#[^\r\n]*)?\r?$",
        raw))
    if len(matches) != 1 or matches[0].group(2).decode("ascii") != mode:
        raise ValueError("CURRENT_MODE_POLICY_LITERAL")
    tables = list(re.finditer(rb"(?m)^[ \t]*\[scheduler\][ \t]*(?:#[^\r\n]*)?\r?$", raw))
    if (len(tables) != 1 or tables[0].end() > matches[0].start()
            or re.search(rb"(?m)^[ \t]*\[", raw[tables[0].end():matches[0].start()])):
        raise ValueError("CURRENT_MODE_POLICY_TABLE")
    start, end = matches[0].span(2)
    paired = {}
    for target in ("SINGLE", "THUNDER"):
        variant = raw[:start] + target.encode("ascii") + raw[end:]
        expected = dict(document, scheduler=dict(document["scheduler"], EXECUTION_MODE=target))
        if tomllib.loads(variant.decode("utf-8")) != expected:
            raise ValueError("CURRENT_MODE_POLICY_AMBIGUOUS_SPAN")
        paired[target] = hashlib.sha256(variant).hexdigest()
    return {"schema": "R141_PERFORMANCE_MODE_POLICY_V1", "path": "config/coordinator.toml",
            "mode": mode, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
            "mode_sha256": paired}


def check_performance_mode_policy(raw: bytes, measured: dict, current: dict) -> None:
    """Check the two exact byte variants; this grants no dispatch or math authority."""
    expected = performance_mode_policy(raw)
    if measured != expected:
        raise ValueError("CURRENT_MEASURED_POLICY_CHANGED")
    if (set(current) != set(expected) or current["schema"] != expected["schema"]
            or current["path"] != expected["path"] or current["mode"] not in ("SINGLE", "THUNDER")
            or current["mode_sha256"] != expected["mode_sha256"]
            or current["sha256"] != expected["mode_sha256"][current["mode"]]
            or type(current["bytes"]) is not int
            or current["bytes"] != expected["bytes"] + len(current["mode"]) - len(expected["mode"])):
        raise ValueError("CURRENT_MODE_POLICY_CHANGED")


def math_policy_sha256(policy: dict[str, str]) -> str:
    values = {
        key: str(policy.get(key, ""))
        for key in MATH_POLICY_KEYS
    }
    raw = json.dumps(values, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def lake_max_from_policy(policy: dict[str, str]) -> int:
    n = policy_int(policy, "LAKE_MAX_CAPACITY", 0)
    if n <= 0:
        n = policy_int(policy, "LEAN_BUILD_CAPACITY", DEFAULT_CAPACITY)
    if n < 1:
        n = DEFAULT_CAPACITY
    return min(n, LAKE_HARD_MAX)

def capacity_from_policy(policy: dict[str, str]) -> int:
    """Effective Lake tokens, clamped to min(n, 2). Never 3+. Does not rewrite MAX."""
    max_n = lake_max_from_policy(policy)
    n = policy_int(policy, "LAKE_DEFAULT_CAPACITY", 0)
    if n <= 0:
        n = policy_int(policy, "LEAN_BUILD_CAPACITY", max_n)
    if n < 1:
        n = DEFAULT_CAPACITY
    return min(n, max_n)

def max_active_from_policy(policy: dict[str, str]) -> int:
    """Inclusive tree-wide cap: legal concurrent max is this number (H <= cap)."""
    # MAX_ACTIVE_WORKERS is canonical.  The old name is accepted only as a
    # compatibility input for historical fixtures, never as live config.
    n = policy_int(policy, "MAX_ACTIVE_WORKERS", 0)
    if n <= 0:
        n = policy_int(policy, "MAX_ACTIVE_SUBAGENTS", 0)
    if n > 0:
        return n
    return DEFAULT_MAX_ACTIVE

def target_active_from_policy(policy: dict[str, str]) -> int:
    """Telemetry only. Must not be used as a spawn-if condition."""
    n = policy_int(policy, "TARGET_ACTIVE_WORKERS", 0)
    if n <= 0:
        n = policy_int(policy, "TELEMETRY_TARGET_ACTIVE", 0)
    if n <= 0:
        n = policy_int(policy, "TARGET_ACTIVE_SUBAGENTS", 0)
    if n > 0:
        return n
    return DEFAULT_TARGET_ACTIVE

def preferred_band_from_policy(policy: dict[str, str]) -> tuple[int, int]:
    """Telemetry only. Must not be used as a spawn-if condition."""
    pair = band_pair(policy.get("PREFERRED_ACTIVE_BAND", ""))
    if pair is not None:
        return pair
    lo = policy_int(policy, "TELEMETRY_BAND_LO", 0)
    hi = policy_int(policy, "TELEMETRY_BAND_HI", 0)
    if lo > 0 and hi > 0:
        return (lo, hi) if lo <= hi else (hi, lo)
    return DEFAULT_BAND_LO, DEFAULT_BAND_HI

def root_reserve_from_policy(policy: dict[str, str]) -> int:
    raw = policy.get("ROOT_RESERVE_SLOTS", "")
    n = leading_int(raw)
    if n is not None and n >= 0:
        return n
    return DEFAULT_ROOT_RESERVE

def soft_fill_ceiling_from_policy(policy: dict[str, str]) -> int:
    cap = max_active_from_policy(policy)
    reserve = root_reserve_from_policy(policy)
    return max(0, cap - reserve)

def refill_threshold_from_policy(policy: dict[str, str]) -> int:
    n = policy_int(policy, "REFILL_THRESHOLD", 0)
    if n > 0:
        return n
    return DEFAULT_REFILL_THRESHOLD

def scout_fraction_from_policy(policy: dict[str, str]) -> float:
    raw = str(policy.get("SCOUT_BUDGET_FRACTION", "") or "").strip()
    if not raw:
        return DEFAULT_SCOUT_FRACTION
    try:
        v = float(raw.split()[0])
    except ValueError:
        return DEFAULT_SCOUT_FRACTION
    if v <= 0:
        return DEFAULT_SCOUT_FRACTION
    return min(0.5, v)

def policy_flag(policy: dict[str, str], key: str, default: bool = False) -> bool:
    raw = str(policy.get(key, "") or "").strip()
    if not raw:
        return default
    token = raw.split()[0].rstrip(".,;:")
    u = token.upper()
    if u in TRUTHY_FLAGS:
        return True
    if u in FALSY_FLAGS:
        return False
    return default

def architecture_config_enabled(root: Path) -> bool:
    """Compatibility name retained for callers; V6 has no repair override."""
    return False

def architecture_task_class(value: Any) -> str:
    if isinstance(value, dict):
        raw = value.get("task_class", "")
    else:
        try:
            raw = value["task_class"]
        except (KeyError, IndexError, TypeError):
            raw = ""
    return str(raw or "").strip().upper()

def is_architecture_task(row: Any) -> bool:
    """Explicit architecture card test; math cards never become architecture by inference."""
    cls = architecture_task_class(row)
    return cls in ARCHITECTURE_TASK_CLASSES or cls.startswith("ARCHITECTURE_")

def repo_worker_cap_from_policy(policy: dict[str, str]) -> int:
    n = policy_int(policy, "REPO_WORKER_CAP", 0)
    if n > 0:
        return n
    return max_active_from_policy(policy)

def runtime_worker_cap(conn: sqlite3.Connection) -> Optional[int]:
    """Runtime fact supplied by the root harness; absent means UNKNOWN."""
    n = parse_harness_count(os.environ.get("COORD_RUNTIME_WORKER_CAP", ""))
    if n is not None and n > 0:
        return n
    raw = str(meta_get(conn, RUNTIME_WORKER_CAP_META, "") or "")
    n = parse_harness_count(raw.split("@", 1)[0])
    return n if n is not None and n > 0 else None


def runtime_worker_cap_fresh(conn: sqlite3.Connection, max_age_s: int = 3600) -> Optional[int]:
    """M05: only a *fresh* host hard cap may throttle dispatch.

    - Env-declared caps are treated as current facts (the harness speaks now).
    - Meta-stored caps are honored only within ``max_age_s``; after that they
      are stale telemetry and must not permanently lock the system.
    """
    n = parse_harness_count(os.environ.get("COORD_RUNTIME_WORKER_CAP", ""))
    if n is not None and n > 0:
        return n
    raw = str(meta_get(conn, RUNTIME_WORKER_CAP_META, "") or "")
    # Legacy bare integers are telemetry, not timeless authority. Only an
    # explicitly time-bound observation may lower the repository hard cap.
    if "@" not in raw:
        return None
    value_raw, ts_raw = raw.split("@", 1)
    n = parse_harness_count(value_raw)
    if n is None or n <= 0 or not ts_raw.strip():
        return None
    try:
        parsed = parse_iso(ts_raw.strip())
        if parsed is None or age_seconds(ts_raw.strip()) >= max_age_s:
            return None
    except Exception:
        return None
    return n


def effective_worker_cap(root: Path, conn: sqlite3.Connection) -> int:
    """M05: C_dispatch = min(repo, max_active, fresh host hard cap).

    Unknown or stale host observations do not throttle; a fresh hard cap of 1
    must prevent a second spawn.  SINGLE always has child capacity 0.
    """
    pol = load_policy(root)
    if execution_mode(pol) == "SINGLE":
        return 0
    caps = [repo_worker_cap_from_policy(pol), max_active_from_policy(pol)]
    host_cap = runtime_worker_cap_fresh(conn)
    if host_cap is not None:
        caps.append(int(host_cap))
    return min(caps)

def runtime_soft_fill_ceiling(root: Path, conn: sqlite3.Connection) -> int:
    """Mode-derived child fill ceiling; runtime cap is telemetry only."""
    pol = load_policy(root)
    if execution_mode(pol) == "SINGLE":
        return 0
    return min(soft_fill_ceiling_from_policy(pol), effective_worker_cap(root, conn))


# M07: explicit role enum and per-role concurrency caps.
ROLE_ENUM = (
    "prover",
    "literature",
    "verifier",
    "integrator_writer",
    "integrator_auditor",
    "scout",
    "root_child",
    "harness_reconcile",
)
DEFAULT_ROLE_CAPS = {
    "prover": 32,
    "literature": 8,
    "verifier": 8,
    "integrator_writer": 2,
    "integrator_auditor": 2,
    "scout": 6,
    "root_child": 50,
    "harness_reconcile": 1,
}


def role_cap(root: Path, role: str) -> int:
    pol = load_policy(root)
    key = f"ROLE_CAP_{str(role or '').upper()}"
    n = policy_int(pol, key, 0)
    if n > 0:
        return n
    return int(DEFAULT_ROLE_CAPS.get(str(role or "").lower(), 0))


def normalize_role(role: str) -> str:
    r = str(role or "").strip().lower().replace("-", "_")
    aliases = {
        "worker": "prover",
        "prove": "prover",
        "lit": "literature",
        "audit": "integrator_auditor",
        "integrator": "integrator_writer",
        "writer": "integrator_writer",
        "child": "root_child",
    }
    r = aliases.get(r, r)
    return r if r in ROLE_ENUM else ""


def role_dispatch_allowed(root: Path, conn: sqlite3.Connection, role: str, task_class: str = "") -> tuple[bool, str]:
    """M07: role/class caps form a complete scheduling constraint.

    - unknown role is refused
    - per-role HELD count must stay under its cap
    - integrator_auditor cannot be assigned a write-class task
    """
    r = normalize_role(role)
    if not r:
        return False, "UNKNOWN_ROLE"
    cap = role_cap(root, r)
    if cap <= 0:
        return False, "ROLE_CAP_ZERO"
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM agent_slots WHERE state='HELD' AND role=?",
            (r,),
        ).fetchone()
        held = int(row["n"] if isinstance(row, sqlite3.Row) else row[0]) if row else 0
    except sqlite3.OperationalError:
        held = 0
    if held >= cap:
        return False, f"ROLE_CAP_FULL:{r}:{held}/{cap}"
    cls = str(task_class or "").upper()
    if r == "integrator_auditor" and any(k in cls for k in ("WRITE", "INTEGRATE", "MERGE", "PROMOTE")):
        return False, "AUDITOR_CANNOT_WRITE_CANDIDATES"
    return True, f"ROLE_OK:{r}:{held}/{cap}"

def architecture_mode_enabled(conn: sqlite3.Connection, root: Path) -> bool:
    """Retired V5 compatibility predicate; never gates live dispatch in V6."""
    return False

def literature_gate_enabled(root: Path) -> bool:
    return policy_flag(load_policy(root), "LIT_GATE_ENABLED", True)

def literature_unknown_scout_limit(root: Path) -> int:
    n = policy_int(load_policy(root), "LIT_UNKNOWN_SCOUT_LIMIT", 0)
    return min(2, max(1, n or DEFAULT_LIT_UNKNOWN_SCOUT_LIMIT))

def autm2_fibre_dispatch_suppressed(root: Path) -> bool:
    pol = load_policy(root)
    return policy_flag(pol, "SUPPRESS_AUTM2_FIBRE_DISPATCH", True) or policy_flag(
        pol, "FROZEN_AUTM2_XP_YP", True
    )

def truthy_rec(rec: dict[str, Any], key: str) -> bool:
    raw = rec.get(key, False)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return int(raw) != 0
    token = str(raw or "").strip().split()[0].rstrip(".,;:").upper()
    return token in TRUTHY_FLAGS

def is_autm2_fibre_task_id(task_id: str) -> bool:
    return bool(AUTM2_FIBRE_RE.match(str(task_id or "")))

def parse_harness_count(raw: str) -> Optional[int]:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        n = int(s)
    except ValueError:
        return None
    if n < 0:
        return None
    return n

def harness_live_count_label(conn: Optional[sqlite3.Connection] = None) -> str:
    n = parse_harness_count(os.environ.get("COORD_HARNESS_LIVE_COUNT", ""))
    if n is None and conn is not None:
        n = parse_harness_count(meta_get(conn, "harness_live_count", ""))
    if n is None:
        return "UNKNOWN"
    return str(n)

def harness_persist_authorized(args: argparse.Namespace) -> bool:
    """Tree-wide H persist is root-only. Parent --root PATH is not authorization."""
    if bool(getattr(args, "harness_role_root", False)):
        return True
    role = os.environ.get("COORD_HARNESS_ROLE", "").strip().lower()
    return role == "root"

def ready_reservoir_target_from_policy(policy: dict[str, str]) -> tuple[int, int]:
    raw = policy.get("READY_RESERVOIR_TARGET", "")
    m = BAND_RE.search(raw)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        if lo > hi:
            lo, hi = hi, lo
        return lo, hi
    return 20, 30

def stale_seconds_resolved(policy: dict[str, str], meta_val: Optional[str] = None) -> int:
    env = os.environ.get("COORD_STALE_SECONDS")
    if env:
        try:
            return int(env)
        except ValueError:
            pass
    if meta_val:
        try:
            return int(meta_val)
        except ValueError:
            pass
    return policy_int(policy, "STALE_SECONDS", DEFAULT_STALE_SECONDS)

def resolve_build_timeout_s(cli: Optional[int] = None) -> int:
    """Wall-clock TTL for Lake drain jobs.

    Order: COORD_BUILD_TIMEOUT env (tests), then CLI `--timeout`, then the
    existing `lean --timeout` default (3600). Values <= 0 fall through.
    """
    env = os.environ.get("COORD_BUILD_TIMEOUT")
    if env:
        try:
            n = int(str(env).strip().split()[0])
            if n > 0:
                return n
        except ValueError:
            pass
    if cli is not None:
        try:
            n = int(cli)
            if n > 0:
                return n
        except (TypeError, ValueError):
            pass
    return DEFAULT_BUILD_TIMEOUT_S

def env_lake_effective() -> Optional[int]:
    raw = (os.environ.get("COORD_LAKE_EFFECTIVE_CAP") or "").strip()
    if raw in {"0", "1", "2"}:
        return int(raw)
    return None


def lake_state(conn: Optional[sqlite3.Connection] = None) -> str:
    """Return the broker state; NEVER is an explicit zero-token state."""
    raw = (os.environ.get("COORD_LAKE_STATE") or "").strip().upper()
    if raw in {"GREEN", "AMBER", "RED", "CRITICAL", "NEVER"}:
        return raw
    if conn is not None:
        try:
            stored = str(meta_get(conn, "lake_state", "") or "").strip().upper()
        except sqlite3.Error:
            stored = ""
        if stored in {"GREEN", "AMBER", "RED", "CRITICAL", "NEVER"}:
            return stored
    return memory_state(conn=conn)

def env_memory_label() -> Optional[str]:
    raw = os.environ.get("COORD_MEMORY_STATE", "").strip().upper()
    if raw in MEMORY_LABELS:
        return raw
    return None

def env_host_critical() -> Optional[bool]:
    raw = os.environ.get("COORD_HOST_CRITICAL", "").strip()
    if not raw:
        return None
    token = raw.split()[0].rstrip(".,;:").upper()
    if token in TRUTHY_FLAGS:
        return True
    if token in FALSY_FLAGS:
        return False
    return None

def env_available_pct() -> Optional[float]:
    raw = (os.environ.get("COORD_MEMORY_AVAILABLE_PCT") or "").strip()
    if not raw:
        return None
    try:
        return float(raw.split()[0])
    except ValueError:
        return None

def sample_available_pct() -> Optional[float]:
    """Windows GlobalMemoryStatusEx; None if unavailable. Tests mock via env."""
    mocked = env_available_pct()
    if mocked is not None:
        return mocked
    if os.name != "nt":
        return None
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return None
        total = int(stat.ullTotalPhys or 0)
        avail = int(stat.ullAvailPhys or 0)
        if total <= 0:
            return None
        return 100.0 * avail / total
    except Exception:
        return None

def memory_label_from_pct(pct: Optional[float], policy: dict[str, str]) -> str:
    green = policy_int(policy, "GREEN_AVAILABLE_PCT", DEFAULT_GREEN_AVAILABLE_PCT)
    amber = policy_int(policy, "AMBER_AVAILABLE_PCT", DEFAULT_AMBER_AVAILABLE_PCT)
    critical = policy_int(policy, "CRITICAL_AVAILABLE_PCT", DEFAULT_CRITICAL_AVAILABLE_PCT)
    if critical >= amber:
        critical = max(0, amber - 1)
    if pct is None:
        return "GREEN"
    if pct >= green:
        return "GREEN"
    if pct >= amber:
        return "AMBER"
    if pct >= critical:
        return "RED"
    return "CRITICAL"

def memory_state(
    root: Optional[Path] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> str:
    """GREEN/AMBER/RED/CRITICAL. Env override wins; else sqlite last tick; else live sample."""
    env = env_memory_label()
    if env is not None:
        return env
    if conn is not None:
        try:
            stored = meta_get(conn, "memory_state", "").strip().upper()
        except sqlite3.Error:
            stored = ""
        if stored in MEMORY_LABELS:
            return stored
    pol = load_policy(root) if root is not None else {}
    return memory_label_from_pct(sample_available_pct(), pol)

def host_critical_active(
    root: Optional[Path] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> bool:
    """Telemetry: physical RAM is CRITICAL. Does not pause spawn. Does not kill existing."""
    env = env_host_critical()
    if env is not None:
        return env
    if memory_state(root, conn) == "CRITICAL":
        return True
    if conn is not None:
        try:
            stored = meta_get(conn, "host_critical", "").strip().upper()
        except sqlite3.Error:
            stored = ""
        if stored in TRUTHY_FLAGS:
            return True
    return False

def can_admit_new_compile(cls: str, mem: str, *, root: Optional[Path] = None) -> bool:
    """Memory never DEFERs compiles. Lake EFFECTIVE (1|2) is the only concurrency gate."""
    return True

def apply_memory_tick(conn: sqlite3.Connection, root: Path) -> dict[str, str]:
    """Sample RAM. Agents ignore this. Lake EFFECTIVE is 2 iff GREEN else 1. Never 0."""
    pol = load_policy(root)
    env_lbl = env_memory_label()
    pct = sample_available_pct()
    if env_lbl is not None:
        label = env_lbl
    else:
        label = memory_label_from_pct(pct, pol)
    prev = meta_get(conn, "memory_state", "").strip().upper()
    try:
        streak = int(meta_get(conn, "memory_streak", "0") or "0")
    except ValueError:
        streak = 0
    if label == prev:
        streak += 1
    else:
        streak = 1
    meta_set(conn, "memory_state", label)
    meta_set(conn, "memory_streak", str(streak))
    meta_set(conn, "memory_tick_ts", now_iso())
    if pct is not None:
        meta_set(conn, "memory_available_pct", f"{pct:.2f}")
    meta_set(conn, "lake_backoff", "")
    meta_set(conn, "host_critical", "1" if label == "CRITICAL" else "")
    cap = effective_lake_capacity(root, conn)
    meta_set(conn, "capacity", str(cap))
    return {
        "MEMORY_STATE": label,
        "MEMORY_STREAK": str(streak),
        "LAKE_BACKOFF": "OFF",
        "HOST_CRITICAL": "TRUE" if label == "CRITICAL" else "FALSE",
        "LAKE_EFFECTIVE_CAPACITY": str(cap),
    }

def effective_lake_capacity(root: Path, conn: Optional[sqlite3.Connection] = None) -> int:
    """Mode-independent broker limit with SINGLE serialization and NEVER=0."""
    pol = load_policy(root)
    max_n = lake_max_from_policy(pol)
    if lake_state(conn) == "NEVER":
        return 0
    env_n = env_lake_effective()
    if env_n is not None:
        value = max(0, min(env_n, max_n))
        return min(value, 1) if execution_mode(pol) == "SINGLE" else value
    default_n = max(1, min(capacity_from_policy(pol), max_n))
    if execution_mode(pol) == "SINGLE":
        default_n = min(default_n, 1)
    if not policy_flag(pol, "LAKE_ADAPTIVE_BACKOFF", True):
        return default_n
    mem = memory_state(root, conn)
    if mem == "GREEN":
        return default_n
    return 1
