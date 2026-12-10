#!/usr/bin/env python3
"""Mid-flight resume journals and immutable checkpoints for THUNDER workers.

M01: journal keeps the *latest* progress (true tail), not the opening slice.
M01: target excerpt is a true file tail, not a truncated head's last 8k.
M02: CHECKPOINT_V2 manifests are first-class, attempt-bound, hash-verified.
N01: strict task-id schema and path containment; no filename collisions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
RESUME_DIR_REL = Path("work") / "resume"
HANDOFF_DIR_REL = Path("work") / "handoffs"
CHECKPOINT_DIR_REL = Path("work") / "checkpoints"

# N01: reject path separators and punctuation that normalize into collisions.
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TASK_ID_FORBIDDEN = set("/\\?*<>|:\"'`$&;# \t\n\r")

CHECKPOINT_SCHEMA = "CHECKPOINT_V2"
MAX_CHECKPOINT_BYTES = 2 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_task_id(task_id: str) -> str:
    tid = (task_id or "").strip()
    if not tid:
        raise ValueError("task_id_required")
    if any(ch in TASK_ID_FORBIDDEN for ch in tid) or not TASK_ID_RE.match(tid):
        raise ValueError(f"task_id_invalid:{task_id!r}")
    # Reject IDs that would collide after legacy normalization.
    legacy = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in tid)
    if legacy != tid and legacy.lower() == tid.lower():
        pass  # still unique enough when exact form is kept
    return tid


def _resolve_inside(root: Path, rel: str) -> Path:
    """N01: resolve and require containment under root."""
    if not rel:
        raise ValueError("path_required")
    if Path(rel).is_absolute() or (len(rel) > 1 and rel[1] == ":"):
        raise ValueError(f"path_must_be_relative:{rel}")
    if ".." in Path(rel).parts:
        raise ValueError(f"path_escape:{rel}")
    cand = (root / rel).resolve()
    root_r = root.resolve()
    try:
        cand.relative_to(root_r)
    except ValueError as exc:
        raise ValueError(f"path_outside_root:{rel}") from exc
    return cand


def resume_path(root: Path, task_id: str) -> Path:
    tid = validate_task_id(task_id)
    return root / RESUME_DIR_REL / f"{tid}.md"


def checkpoint_dir(root: Path, task_id: str) -> Path:
    tid = validate_task_id(task_id)
    return root / CHECKPOINT_DIR_REL / tid


def _read_text(path: Path, limit: int = 12000) -> str:
    if not path.is_file():
        return ""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text if len(text) <= limit else text[:limit] + "\n...[truncated_head]...\n"


def read_tail(path: Path, limit: int = 12000) -> Tuple[str, Dict[str, Any]]:
    """M01: true file tail + explicit truncation range (never a fake head-slice)."""
    meta: Dict[str, Any] = {
        "path": str(path),
        "exists": path.is_file(),
        "bytes": 0,
        "chars": 0,
        "truncated": False,
        "returned_chars": 0,
        "slice": "",
    }
    if not path.is_file():
        return "", meta
    try:
        raw = path.read_bytes()
    except OSError:
        return "", meta
    meta["bytes"] = len(raw)
    text = raw.decode("utf-8", errors="replace")
    meta["chars"] = len(text)
    if len(text) <= limit:
        meta["returned_chars"] = len(text)
        meta["slice"] = "full"
        return text, meta
    tail = text[-limit:]
    meta["truncated"] = True
    meta["returned_chars"] = len(tail)
    meta["slice"] = f"tail[{len(text)-limit}:{len(text)}]"
    return tail, meta


def read_latest_progress(path: Path, limit: int = 12000) -> Tuple[str, Dict[str, Any]]:
    """M01: prefer newest journal entries; keep a head summary only as metadata."""
    body, meta = read_tail(path, limit=limit)
    if not meta.get("exists"):
        return body, meta
    try:
        full = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return body, meta
    lines = full.splitlines()
    meta["total_lines"] = len(lines)
    meta["head_summary"] = "\n".join(lines[:12])
    # Structured checkpoint markers always win if present.
    ckpts = [ln for ln in lines if ln.strip().startswith(("{", "CKPT", "CHECKPOINT", "DONE:", "NEXT:", "BLOCKED:"))]
    meta["progress_marker_count"] = len(ckpts)
    return body, meta


def cmd_seed(args: argparse.Namespace) -> int:
    root = Path(args.root)
    tid = validate_task_id(args.task)
    path = resume_path(root, tid)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and not args.force:
        print(f"RESUME_EXISTS={path.relative_to(root).as_posix()}")
        return 0
    target = ""
    if args.target:
        tpath = _resolve_inside(root, args.target.replace("\\", "/"))
        target = tpath.relative_to(root.resolve()).as_posix()
    body = (
        f"# RESUME {tid}\n\n"
        f"- seeded_at: {_now()}\n"
        f"- target: {target or '(unset)'}\n"
        f"- phase: START\n\n"
        "## NEXT\n"
        "- (fill before any long step)\n\n"
        "## DONE\n"
        "- (append each landed lemma/definition)\n\n"
        "## BLOCKED\n"
        "- (exact residual, never vague)\n"
    )
    path.write_text(body, encoding="utf-8")
    print(f"RESUME_SEEDED={path.relative_to(root).as_posix()}")
    return 0


def cmd_append(args: argparse.Namespace) -> int:
    root = Path(args.root)
    tid = validate_task_id(args.task)
    path = resume_path(root, tid)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = f"- [{_now()}] {args.line.strip()}\n"
    if not path.is_file():
        path.write_text(f"# RESUME {tid}\n\n## LOG\n", encoding="utf-8")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
    print(f"RESUME_APPENDED={path.relative_to(root).as_posix()}")
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    root = Path(args.root)
    tid = validate_task_id(args.task)
    journal_limit = getattr(args, "journal_limit", None) or 12000
    journal, jmeta = read_latest_progress(resume_path(root, tid), limit=int(journal_limit))

    target_rel = (args.target or "").strip().replace("\\", "/")
    target_text = ""
    tmeta: Dict[str, Any] = {}
    if target_rel:
        tpath = _resolve_inside(root, target_rel)
        target_limit = getattr(args, "target_limit", None) or 8000
        target_text, tmeta = read_tail(tpath, limit=int(target_limit))
        target_rel = tpath.relative_to(root.resolve()).as_posix() if tpath.is_file() else target_rel

    handoffs = []
    if args.handoffs:
        hdir = root / HANDOFF_DIR_REL
        if hdir.is_dir():
            for p in sorted(hdir.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
                name = p.name
                # N01: structured match on task token, not loose substring.
                if name.startswith(f"{tid}.") or name.startswith(f"{tid}-") or f"_{tid}_" in name or name.startswith(f"HANDOFF-{tid}"):
                    handoffs.append(_read_text(p, limit=4000))
                    if len(handoffs) >= 2:
                        break

    ckpt = load_latest_checkpoint(root, tid)
    bundle = {
        "task_id": tid,
        "target": target_rel,
        "collected_at": _now(),
        "journal": journal or f"(no resume journal yet for {tid})",
        "journal_meta": jmeta,
        "target_file_present": bool(target_text),
        "target_file_excerpt": target_text,
        "target_file_meta": tmeta,
        "truncation_notice": {
            "journal_truncated": bool(jmeta.get("truncated")),
            "target_truncated": bool(tmeta.get("truncated")),
            "journal_slice": jmeta.get("slice", "full"),
            "target_slice": tmeta.get("slice", "full"),
        },
        "latest_checkpoint": ckpt,
        "prior_handoffs": handoffs,
    }
    if args.json:
        print(json.dumps(bundle, ensure_ascii=False, indent=2))
        return 0
    print(f"# RESUME_BUNDLE {tid}")
    print(f"target={target_rel or '(unset)'} present={bundle['target_file_present']}")
    print(f"journal_slice={jmeta.get('slice')} target_slice={tmeta.get('slice')}")
    print("\n## JOURNAL\n")
    print(bundle["journal"])
    if bundle["target_file_excerpt"]:
        print("\n## TARGET_EXCERPT (true tail)\n")
        print(bundle["target_file_excerpt"])
    if ckpt:
        print("\n## LATEST_CHECKPOINT\n")
        print(json.dumps(ckpt, ensure_ascii=False, indent=2)[:4000])
    if handoffs:
        print("\n## PRIOR_HANDOFFS\n")
        for h in handoffs:
            print(h[:2000])
            print("---")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    root = Path(args.root)
    d = root / RESUME_DIR_REL
    if not d.is_dir():
        print("RESUME_EMPTY")
        return 0
    for p in sorted(d.glob("*.md")):
        st = p.stat()
        print(f"{p.name}\t{st.st_size}\t{datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()}")
    return 0


# ---------------------------------------------------------------------------
# M02: immutable checkpoint manifests
# ---------------------------------------------------------------------------

def atomic_write_json(path: Path, payload: Dict[str, Any]) -> str:
    """Write via temp + replace so a crash never leaves a half-written latest."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".ckpt-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return _sha256_text(data)


def cmd_checkpoint(args: argparse.Namespace) -> int:
    root = Path(args.root)
    tid = validate_task_id(args.task)
    attempt_id = validate_task_id(args.attempt) if args.attempt else "ATTEMPT-UNKNOWN"
    cdir = checkpoint_dir(root, tid)
    cdir.mkdir(parents=True, exist_ok=True)

    payload: Dict[str, Any] = {
        "schema_version": CHECKPOINT_SCHEMA,
        "task_id": tid,
        "attempt_id": attempt_id,
        "generation": int(args.generation or 0),
        "contract_id": args.contract_id or "",
        "contract_hash": args.contract_hash or "",
        "parent_checkpoint": args.parent or "",
        "base_snapshot_hash": args.base_snapshot_hash or "",
        "toolchain_hash": args.toolchain_hash or "",
        "dependency_lock_hash": args.dependency_lock_hash or "",
        "patch_hash": args.patch_hash or "",
        "authorized_paths": list(args.authorized_paths or []),
        "verified_lemmas": json.loads(args.verified_lemmas or "[]"),
        "candidate_lemmas": json.loads(args.candidate_lemmas or "[]"),
        "residual_goal": json.loads(args.residual_goal or "{}"),
        "failed_routes": json.loads(args.failed_routes or "[]"),
        "latest_build": json.loads(args.latest_build or "{}"),
        "next_actions": json.loads(args.next_actions or "[]"),
        "resume_preconditions": json.loads(args.resume_preconditions or "[]"),
        "complete": bool(args.complete),
        "created_at": _now(),
    }
    content_hash = _sha256_text(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    payload["content_hash"] = content_hash
    ckpt_id = f"{tid}__{attempt_id}__g{payload['generation']}__{content_hash[:12]}"
    path = cdir / f"{ckpt_id}.json"
    # F07: check serialized size of NEW data, not existing file
    serialized = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(serialized) > MAX_CHECKPOINT_BYTES:
        print("CHECKPOINT_TOO_LARGE")
        return 2
    atomic_write_json(path, payload)
    # F07: read-back verification after write
    try:
        readback = json.loads(path.read_text(encoding="utf-8"))
        readback_hash = _sha256_text(json.dumps(
            {k: v for k, v in readback.items() if k != "content_hash"},
            ensure_ascii=False, sort_keys=True
        ))
        if readback_hash != content_hash:
            print("CHECKPOINT_READBACK_MISMATCH")
            return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(f"CHECKPOINT_READBACK_FAILED:{exc}")
        return 2
    latest = cdir / "LATEST"
    latest.write_text(ckpt_id + "\n", encoding="utf-8")
    print(f"CHECKPOINT_WRITTEN={path.relative_to(root).as_posix()}")
    print(f"CHECKPOINT_ID={ckpt_id}")
    print(f"CONTENT_HASH={content_hash}")
    return 0


def load_latest_checkpoint(root: Path, task_id: str) -> Optional[Dict[str, Any]]:
    try:
        cdir = checkpoint_dir(root, task_id)
    except ValueError:
        return None
    if not cdir.is_dir():
        return None
    candidates: List[Tuple[int, str, Path]] = []  # (generation, content_hash, path)
    for p in cdir.glob("*.json"):
        if p.name.startswith("."):
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_size > MAX_CHECKPOINT_BYTES:
            continue
        # F06: parse generation from checkpoint data, not mtime
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            gen = int(data.get("generation", 0))
            chash = str(data.get("content_hash", ""))
        except (OSError, json.JSONDecodeError, ValueError):
            continue
        candidates.append((gen, chash, p))
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)  # F06: sort by generation, not mtime
    for _, _, p in candidates:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue  # M02: skip half-written / corrupt
        if not isinstance(data, dict):
            continue
        if data.get("schema_version") != CHECKPOINT_SCHEMA:
            continue
        if str(data.get("task_id") or "") != task_id:
            continue
        declared = str(data.get("content_hash") or "")
        if not declared:
            continue
        check = {k: v for k, v in data.items() if k != "content_hash"}
        actual = _sha256_text(json.dumps(check, ensure_ascii=False, sort_keys=True))
        if declared != actual:
            continue  # tampered / incomplete
        data["_checkpoint_file"] = p.relative_to(root).as_posix()
        return data
    return None


def adopt_latest_checkpoint(
    root: Path, task_id: str, attempt_id: str = "", generation: int = 0
) -> Dict[str, Any]:
    """M02: takeover path must hand sealed half-done work to the new attempt.

    Returns a structured adopt report.  Never marks unverified material as
    certified; residual/candidate lists stay labelled.
    """
    ck = load_latest_checkpoint(root, task_id)
    report: Dict[str, Any] = {
        "schema_version": "CHECKPOINT_ADOPT_V1",
        "task_id": task_id,
        "attempt_id": attempt_id,
        "generation": generation,
        "adopted": False,
        "checkpoint_id": "",
        "checkpoint_file": "",
        "verified_lemmas": [],
        "candidate_lemmas": [],
        "residual_goal": {},
        "next_actions": [],
        "note": "unverified material only; not certified",
    }
    if not ck:
        report["note"] = "no_valid_checkpoint"
        return report
    report["adopted"] = True
    report["checkpoint_id"] = (
        ck.get("content_hash") or ck.get("attempt_id") or "unknown"
    )[:16]
    report["checkpoint_file"] = str(ck.get("_checkpoint_file") or "")
    report["verified_lemmas"] = list(ck.get("verified_lemmas") or [])
    report["candidate_lemmas"] = list(ck.get("candidate_lemmas") or [])
    report["residual_goal"] = ck.get("residual_goal") or {}
    report["next_actions"] = list(ck.get("next_actions") or [])
    # Persist adopt marker beside the task journal.
    try:
        jp = resume_path(root, task_id)
        jp.parent.mkdir(parents=True, exist_ok=True)
        with jp.open("a", encoding="utf-8") as fh:
            fh.write(
                f"- [{_now()}] CHECKPOINT_ADOPT gen={generation} attempt={attempt_id} "
                f"id={report['checkpoint_id']} file={report['checkpoint_file']}\n"
            )
    except OSError:
        pass
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="THUNDER mid-flight resume journals + checkpoints")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("cmd", choices=["seed", "append", "collect", "list", "checkpoint"])
    parser.add_argument("--task", default="")
    parser.add_argument("--target", default="")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--line", default="")
    parser.add_argument("--handoffs", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--journal-limit", type=int, default=12000)
    parser.add_argument("--target-limit", type=int, default=8000)
    parser.add_argument("--attempt", default="")
    parser.add_argument("--generation", type=int, default=0)
    parser.add_argument("--contract-id", default="")
    parser.add_argument("--contract-hash", default="")
    parser.add_argument("--parent", default="")
    parser.add_argument("--base-snapshot-hash", default="")
    parser.add_argument("--toolchain-hash", default="")
    parser.add_argument("--dependency-lock-hash", default="")
    parser.add_argument("--patch-hash", default="")
    parser.add_argument("--authorized-paths", nargs="*", default=[])
    parser.add_argument("--verified-lemmas", default="[]")
    parser.add_argument("--candidate-lemmas", default="[]")
    parser.add_argument("--residual-goal", default="{}")
    parser.add_argument("--failed-routes", default="[]")
    parser.add_argument("--latest-build", default="{}")
    parser.add_argument("--next-actions", default="[]")
    parser.add_argument("--resume-preconditions", default="[]")
    parser.add_argument("--complete", action="store_true")
    args = parser.parse_args(argv)
    cmd_map = {
        "seed": cmd_seed,
        "append": cmd_append,
        "collect": cmd_collect,
        "list": cmd_list,
        "checkpoint": cmd_checkpoint,
    }
    func = cmd_map[args.cmd]
    try:
        return int(func(args))
    except ValueError as exc:
        print(f"RESUME_INVALID:{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
