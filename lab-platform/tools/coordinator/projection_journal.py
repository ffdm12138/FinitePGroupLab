#!/usr/bin/env python3
"""Exact shared-projection manifests and write journals.

Main-owned callers supply the write scope and completed outcome. This module
contains no task lifecycle, transaction orchestration, snapshots, or CLI.
"""
from __future__ import annotations

from core import Optional, transaction_dir, atomic_write_bytes, TRANSACTION_OPERATION_PATHS

from core import (
    Any,
    Iterable,
    Path,
    SHARED_PROJECTION_MANIFEST_REL,
    SHARED_PROJECTION_PROTECTED_FILES,
    SHARED_PROJECTION_PROTECTED_PREFIXES,
    SHARED_PROJECTION_TRANSIENT_SUFFIXES,
    SHARED_PROJECTION_VOLATILE_PREFIXES,
    SHARED_PROJECTION_VOLATILE_RELS,
    atomic_write_json,
    file_sha256,
    hashlib,
    json,
    now_iso,
    root_relative_path,
)


def shared_projection_paths(root: Path) -> list[Path]:
    """Every shared projection a worker must never mutate."""
    root = Path(root)
    found: list[Path] = []

    def accept(path: Path) -> bool:
        if not path.is_file():
            return False
        if "__pycache__" in path.parts:
            return False
        name = path.name
        if name.endswith(SHARED_PROJECTION_TRANSIENT_SUFFIXES):
            return False
        if ".transition.tmp" in name:
            return False
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            return False
        if rel in SHARED_PROJECTION_VOLATILE_RELS:
            return False
        if rel == SHARED_PROJECTION_MANIFEST_REL.as_posix():
            return False
        return not rel.startswith(SHARED_PROJECTION_VOLATILE_PREFIXES)

    for rel in SHARED_PROJECTION_PROTECTED_PREFIXES:
        base = root / rel
        if not base.exists():
            continue
        if base.is_file():
            if accept(base):
                found.append(base)
            continue
        for path in sorted(base.rglob("*")):
            if accept(path):
                found.append(path)
    for rel in SHARED_PROJECTION_PROTECTED_FILES:
        path = root / rel
        if accept(path) and path not in found:
            found.append(path)
    return sorted(found, key=lambda p: p.as_posix().casefold())

def shared_projection_manifest_path(root: Path) -> Path:
    return root / SHARED_PROJECTION_MANIFEST_REL

def build_shared_projection_manifest(root: Path) -> dict[str, Any]:
    root = Path(root)
    files: list[dict[str, Any]] = []
    for path in shared_projection_paths(root):
        rel = path.relative_to(root).as_posix()
        if rel == SHARED_PROJECTION_MANIFEST_REL.as_posix():
            continue
        files.append({"path": rel, "sha256": file_sha256(path), "size": path.stat().st_size})
    return {
        "schema_version": "SHARED_PROJECTION_MANIFEST_V1",
        "generated_at": now_iso(),
        "root": str(root),
        "protected_prefixes": list(SHARED_PROJECTION_PROTECTED_PREFIXES),
        "protected_files": list(SHARED_PROJECTION_PROTECTED_FILES),
        "file_count": len(files),
        "files": files,
        "threat_model": "PROCESS_ISOLATION_ASSUMPTION; fail-closed drift detection",
    }

class ProjectionJournalError(ValueError):
    pass


def _protected_projection_rel(root: Path, raw: str) -> str | None:
    try:
        rel = root_relative_path(root, raw)
    except ValueError:
        return None
    if (rel == SHARED_PROJECTION_MANIFEST_REL.as_posix()
            or rel in SHARED_PROJECTION_VOLATILE_RELS
            or rel.startswith(SHARED_PROJECTION_VOLATILE_PREFIXES)
            or '__pycache__' in Path(rel).parts
            or Path(rel).name.endswith(SHARED_PROJECTION_TRANSIENT_SUFFIXES)
            or '.transition.tmp' in Path(rel).name):
        return None
    prefixes = [str(p).replace('\\', '/').rstrip('/') for p in SHARED_PROJECTION_PROTECTED_PREFIXES]
    if rel in SHARED_PROJECTION_PROTECTED_FILES or any(rel == p or rel.startswith(p + '/') for p in prefixes):
        return rel
    return None


def _projection_identity(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    if not path.is_file():
        raise ProjectionJournalError('PROJECTION_NOT_A_FILE:' + str(path))
    return {'sha256': file_sha256(path), 'size': path.stat().st_size}


def _projection_ledger(root: Path) -> tuple[dict, dict]:
    path = shared_projection_manifest_path(root)
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
        if value.get('schema_version') != 'SHARED_PROJECTION_MANIFEST_V1' or type(value.get('files')) is not list:
            raise ValueError('schema')
        rows = value['files']
        entries = {r['path']: r for r in rows}
        if len(entries) != len(rows) or any(type(r) is not dict or not isinstance(r.get('sha256'), str)
                                           or type(r.get('size')) is not int for r in rows):
            raise ValueError('entries')
        return value, entries
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ProjectionJournalError('SHARED_MANIFEST_UNREADABLE') from exc


def capture_shared_projection(root: Path, rel_paths: Iterable[str], *, operation: str) -> dict:
    """Capture only a named Main writer's protected before-images, before its write.

    Existing drift in that same file refuses the operation. Unrelated paths are
    never adopted here. An absent optional legacy manifest stays absent.
    """
    if not isinstance(operation, str) or not operation:
        raise ProjectionJournalError('PROJECTION_OPERATION_REQUIRED')
    paths = sorted({p for raw in rel_paths if (p := _protected_projection_rel(root, str(raw))) is not None})
    present = shared_projection_manifest_path(root).is_file()
    entries = _projection_ledger(root)[1] if present else {}
    before = {}
    for rel in paths:
        actual = _projection_identity(root / rel)
        row = entries.get(rel)
        recorded = {k: row[k] for k in ('sha256', 'size')} if row is not None else None
        if present and actual != recorded:
            raise ProjectionJournalError('PROJECTION_BEFORE_IMAGE_DRIFT:' + rel)
        before[rel] = actual
    return {'schema': 'SHARED_PROJECTION_WRITE_CAPTURE_V1', 'operation': operation,
            'manifest_present': present, 'before': before}


def commit_shared_projection(root: Path, capture: dict, written_paths: Iterable[str], *,
                             outcome: str = 'COMMITTED', expected_after: dict | None = None) -> dict:
    """Record exact completed writes; never infer a command's outputs from drift.

    Durable transaction callers save capture before APPLYING and pass receipt
    after-hashes on recovery. Repeating the same terminal reconciliation is safe.
    """
    if (type(capture) is not dict or capture.get('schema') != 'SHARED_PROJECTION_WRITE_CAPTURE_V1'
            or outcome not in {'COMMITTED', 'ROLLED_BACK', 'WRITE_COMPLETED'}):
        raise ProjectionJournalError('PROJECTION_CAPTURE_OR_OUTCOME')
    paths = sorted({p for raw in written_paths if (p := _protected_projection_rel(root, str(raw))) is not None})
    if not set(paths) <= set(capture['before']):
        raise ProjectionJournalError('PROJECTION_UNCAPTURED_WRITE')
    if not capture['manifest_present']:
        if shared_projection_manifest_path(root).exists():
            raise ProjectionJournalError('PROJECTION_BASELINE_APPEARED_DURING_WRITE')
        return {'status': 'LEGACY_MANIFEST_ABSENT', 'paths': paths, 'outcome': outcome}
    manifest, entries = _projection_ledger(root)
    journal_id = hashlib.sha256(json.dumps(capture, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    updates = {}
    for rel in paths:
        actual = _projection_identity(root / rel)
        row = entries.get(rel)
        recorded = {k: row[k] for k in ('sha256', 'size')} if row is not None else None
        before = capture['before'][rel]
        if expected_after is not None:
            if rel not in expected_after or (actual['sha256'] if actual else None) != (expected_after[rel] or None):
                raise ProjectionJournalError('PROJECTION_AFTER_IMAGE_MISMATCH:' + rel)
        if outcome == 'ROLLED_BACK' and expected_after is None:
            raise ProjectionJournalError('PROJECTION_ROLLBACK_AFTER_IMAGE_REQUIRED')
        previous = row.get('last_main_write', {}) if row else {}
        already = recorded == actual and previous.get('capture_sha256') == journal_id and previous.get('outcome') == outcome
        if not already and recorded != before:
            raise ProjectionJournalError('PROJECTION_BASELINE_CHANGED_DURING_WRITE:' + rel)
        if actual != recorded:
            updates[rel] = None if actual is None else {
                'path': rel, **actual, 'last_main_write': {
                    'operation': capture['operation'], 'outcome': outcome,
                    'before': before, 'after': actual, 'capture_sha256': journal_id,
                    'recorded_at': now_iso()}}
    if updates:
        for rel, value in updates.items():
            if value is None:
                entries.pop(rel, None)
            else:
                entries[rel] = value
        manifest['files'] = [entries[key] for key in sorted(entries)]
        manifest['file_count'] = len(entries)
        manifest['reconciled_at'] = now_iso()
        atomic_write_json(shared_projection_manifest_path(root), manifest)
    return {'status': 'EXACT_WRITES_RECONCILED', 'paths': paths,
            'changed_entries': sorted(updates), 'outcome': outcome, 'capture_sha256': journal_id}


def projection_write_observer(root: Path, operation: str):
    """Per-output callback for nontransactional snapshots, after each real write."""
    captures = {}
    def observe(path: Path, phase: str) -> None:
        rel = _protected_projection_rel(root, str(path))
        if rel is None:
            return
        if phase == 'before':
            captures[rel] = capture_shared_projection(root, [rel], operation=operation)
        elif phase == 'after' and rel in captures:
            commit_shared_projection(root, captures.pop(rel), [rel], outcome='WRITE_COMPLETED')
        else:
            raise ProjectionJournalError('PROJECTION_OBSERVER_ORDER')
    return observe


def reconcile_shared_projection(root: Path, rel_paths: Iterable[str]) -> None:
    """Journal a Main-authorized write so it is not reported as drift.

    The manifest is a reconciliation ledger, not a write blocker: Main is
    expected to record the projections it legitimately rewrote, and anything
    that changes without such an entry is unauthorized-mutation drift.
    """
    path = shared_projection_manifest_path(root)
    if not path.is_file():
        return
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return
    if not isinstance(manifest, dict):
        return
    entries = {
        str(item.get("path") or ""): item
        for item in manifest.get("files") or []
        if isinstance(item, dict)
    }
    changed = False
    for raw in rel_paths:
        try:
            rel = root_relative_path(root, raw)
        except ValueError:
            continue
        if rel == SHARED_PROJECTION_MANIFEST_REL.as_posix():
            continue
        target = root / rel
        changed = True
        if target.is_file():
            entries[rel] = {
                "path": rel,
                "sha256": file_sha256(target),
                "size": target.stat().st_size,
            }
        else:
            entries.pop(rel, None)
    if not changed:
        return
    manifest["files"] = [entries[key] for key in sorted(entries)]
    manifest["file_count"] = len(manifest["files"])
    manifest["reconciled_at"] = now_iso()
    atomic_write_json(path, manifest)

def write_shared_projection_manifest(root: Path) -> dict[str, Any]:
    manifest = build_shared_projection_manifest(root)
    path = shared_projection_manifest_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(path, manifest)
    return manifest

def verify_shared_projection_manifest(root: Path) -> tuple[bool, list[str]]:
    """Compare the shared projections against the recorded manifest."""
    path = shared_projection_manifest_path(root)
    if not path.is_file():
        return True, []
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False, ["SHARED_MANIFEST_UNREADABLE"]
    recorded = {
        str(item.get("path") or ""): str(item.get("sha256") or "")
        for item in manifest.get("files") or []
        if isinstance(item, dict)
        and str(item.get("path") or "") not in SHARED_PROJECTION_VOLATILE_RELS
        and not str(item.get("path") or "").startswith(SHARED_PROJECTION_VOLATILE_PREFIXES)
    }
    drift: list[str] = []
    for rel in sorted(recorded):
        target = root / rel
        if not target.is_file():
            drift.append("DELETED:" + rel)
            continue
        if file_sha256(target) != recorded[rel]:
            drift.append("MODIFIED:" + rel)
    current = {
        p.relative_to(root).as_posix()
        for p in shared_projection_paths(root)
        if p.relative_to(root).as_posix() != SHARED_PROJECTION_MANIFEST_REL.as_posix()
    }
    for rel in sorted(current - set(recorded)):
        drift.append("ADDED:" + rel)
    return (not drift), drift


def transaction_backup_dir(root: Path, transaction_id: str) -> Path:
    return transaction_dir(root) / (str(transaction_id) + ".backup")


_APPEND_UNDO_MIN_BYTES = 10 * 1024 * 1024
_APPEND_UNDO_REL = "docs/dispatch/tasks.jsonl"


def _prepare_append_undo(root, record, before_bytes, task_states_before, *, replay=False):
    """Describe exact new-card appends; never infer append-only from an op name."""
    rel = _APPEND_UNDO_REL
    operations = record.get("operations") or []
    old = before_bytes.get(rel)
    if (set(before_bytes) != {rel} or not isinstance(old, bytes)
            or (not replay and len(old) <= _APPEND_UNDO_MIN_BYTES) or task_states_before
            or record.get("expected_writes") != [rel]
            or record.get("commit_decision_schema")
            or not operations
            or not all(isinstance(op, dict) and op.get("op") == "CREATE_FOLLOWUP_TASK"
                       and isinstance(op.get("record"), dict) for op in operations)):
        return None
    cards = [op["record"] for op in operations]
    identities = [card.get("task_id") for card in cards]
    if (any(not isinstance(identity, str) or not identity
            or identity != identity.strip() for identity in identities)
            or len(set(identities)) != len(identities)):
        return None
    existing = set()
    for line in old.decode("utf-8").splitlines():
        try:
            row = json.loads(line)
        except (ValueError, TypeError):
            continue  # The existing writer preserves these unrelated raw lines.
        if isinstance(row, dict):
            existing.add(str(row.get("task_id") or "").strip())
    if existing.intersection(identities):
        return None  # Existing-ID upserts retain the original complete-before-image path.
    stem, sep, ordinal = str(record.get("transaction_id") or "").rpartition("-")
    if not replay and sep and ordinal.isdigit() and int(ordinal) > 1:
        prior = transaction_dir(root) / (
            stem + "-" + str(int(ordinal) - 1).zfill(len(ordinal)) + ".json")
        if prior.is_file():
            if prior.stat().st_size > 4 * 1024 * 1024:
                raise ProjectionJournalError("APPEND_UNDO_PRIOR_JOURNAL_TOO_LARGE")
            previous = json.loads(prior.read_text(encoding="utf-8"))
            if previous.get("state") == "ROLLED_BACK" and previous.get("operations") == operations:
                return None  # The existing failed/retry admission consumer requires the full image.
    suffix = (b"\n" if old and not old.endswith((b"\n", b"\r")) else b"")
    suffix += b"".join(json.dumps(card, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                       + b"\n" for card in cards)
    after = hashlib.sha256(old)
    after.update(suffix)
    return {
        "schema": "TRANSACTION_APPEND_UNDO_V1", "path": rel,
        "before_size": len(old), "before_sha256": hashlib.sha256(old).hexdigest(),
        "append_size": len(suffix), "append_sha256": hashlib.sha256(suffix).hexdigest(),
        "after_size": len(old) + len(suffix), "after_sha256": after.hexdigest(),
        "full_backup": "DEFERRED_UNTIL_FAILURE_OR_RECOVERY",
    }



_BASE_SPLICE_REL = "docs/registry/base_contracts.json"
_BASE_SPLICE_MIDDLE_MAX_BYTES = 1024 * 1024


def _prepare_base_splice(root, record, before_bytes, task_states_before, *, replay=False):
    """Bounded exact undo for one canonical contract upsert plus theorem rows."""
    rel = _BASE_SPLICE_REL
    old = before_bytes.get(rel)
    if not isinstance(old, bytes) or (not replay and len(old) <= _APPEND_UNDO_MIN_BYTES):
        return None
    operations = record.get("operations") or []
    allowed_paths = {rel, "docs/registry/theorems.jsonl"}
    kinds = [op.get("op") if isinstance(op, dict) else None for op in operations]
    if (not operations or kinds.count("UPSERT_BASE_CONTRACT") != 1
            or any(kind not in {"UPSERT_BASE_CONTRACT", "UPDATE_THEOREM"} for kind in kinds)
            or not set(before_bytes) <= allowed_paths
            or not set(record.get("expected_writes") or []) <= allowed_paths
            or rel not in (record.get("expected_writes") or [])
            or task_states_before or record.get("commit_decision_schema")):
        raise ProjectionJournalError("BASE_SPLICE_EXACT_UPSERT_SCOPE_REQUIRED")
    payload = next(op.get("record") for op in operations if op["op"] == "UPSERT_BASE_CONTRACT")
    if not isinstance(payload, dict) or not isinstance(payload.get("asset_id"), str) or not payload["asset_id"]:
        raise ProjectionJournalError("BASE_SPLICE_CONTRACT_ID_REQUIRED")
    portfolio = json.loads(old.decode("utf-8"))
    if not isinstance(portfolio, dict) or not isinstance(portfolio.get("assets"), list):
        raise ProjectionJournalError("BASE_SPLICE_PORTFOLIO_REQUIRED")
    # This is exactly the existing writer's data transformation and serializer.
    # Its existing validate_portfolio still runs before the real write.
    portfolio["assets"] = [c for c in portfolio["assets"] if c["asset_id"] != payload["asset_id"]] + [payload]
    after = (json.dumps(portfolio, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    prefix = suffix = 0
    bound, block = min(len(old), len(after)), 65536
    while prefix + block <= bound and old[prefix:prefix + block] == after[prefix:prefix + block]:
        prefix += block
    while prefix < bound and old[prefix] == after[prefix]:
        prefix += 1
    remaining = bound - prefix
    while (suffix + block <= remaining
           and old[len(old) - suffix - block:len(old) - suffix]
           == after[len(after) - suffix - block:len(after) - suffix]):
        suffix += block
    while suffix < remaining and old[len(old) - suffix - 1] == after[len(after) - suffix - 1]:
        suffix += 1
    middle = old[prefix:len(old) - suffix]
    after_middle_size = len(after) - prefix - suffix
    if not replay and max(len(middle), after_middle_size) > _BASE_SPLICE_MIDDLE_MAX_BYTES:
        raise ProjectionJournalError("BASE_SPLICE_MIDDLE_LIMIT_EXCEEDED")
    middle_path = transaction_backup_dir(root, str(record.get("transaction_id") or "")) / (
        hashlib.sha256(rel.encode("utf-8")).hexdigest() + ".before-middle.bin")
    descriptor = {
        "schema": "TRANSACTION_BASE_SPLICE_UNDO_V1", "path": rel,
        "before_size": len(old), "before_sha256": hashlib.sha256(old).hexdigest(),
        "after_size": len(after), "after_sha256": hashlib.sha256(after).hexdigest(),
        "prefix_size": prefix, "suffix_size": suffix, "after_middle_size": after_middle_size,
        "old_middle": {"path": root_relative_path(root, str(middle_path)), "size": len(middle),
                       "sha256": hashlib.sha256(middle).hexdigest()},
        "full_backup": "DEFERRED_UNTIL_FAILURE_OR_RECOVERY",
    }
    return descriptor, middle


def _materialize_base_splice_backup(root, record, before_bytes=None):
    descriptor = _checked_append_undo(record, "base_splice_undo")
    rel = _BASE_SPLICE_REL
    middle_path = transaction_backup_dir(root, str(record.get("transaction_id") or "")) / (
        hashlib.sha256(rel.encode("utf-8")).hexdigest() + ".before-middle.bin")
    middle_binding = descriptor.get("old_middle")
    if (not isinstance(middle_binding, dict)
            or middle_binding.get("path") != root_relative_path(root, str(middle_path))):
        raise ProjectionJournalError("BASE_SPLICE_MIDDLE_DESTINATION_CHANGED")
    middle = middle_path.read_bytes()
    if middle_binding != {"path": root_relative_path(root, str(middle_path)), "size": len(middle),
                           "sha256": hashlib.sha256(middle).hexdigest()}:
        raise ProjectionJournalError("BASE_SPLICE_MIDDLE_CHANGED")
    if before_bytes is None:
        current = (root / rel).read_bytes()
        current_digest = hashlib.sha256(current).hexdigest()
        if len(current) == descriptor["before_size"] and current_digest == descriptor["before_sha256"]:
            old = current
        elif len(current) == descriptor["after_size"] and current_digest == descriptor["after_sha256"]:
            prefix, suffix = descriptor.get("prefix_size"), descriptor.get("suffix_size")
            if (type(prefix) is not int or type(suffix) is not int
                    or min(prefix, suffix) < 0 or prefix + suffix > len(current)):
                raise ProjectionJournalError("BASE_SPLICE_SPAN_CHANGED")
            old = current[:prefix] + middle + (current[len(current) - suffix:] if suffix else b"")
        else:
            raise ProjectionJournalError("BASE_SPLICE_CURRENT_IMAGE_CHANGED")
    else:
        old = before_bytes.get(rel)
        if not isinstance(old, bytes):
            raise ProjectionJournalError("BASE_SPLICE_BEFORE_IMAGE_MISSING")
    expected = _prepare_base_splice(root, record, {rel: old}, [], replay=True)
    capture = record.get("projection_journal_before") or {}
    if (expected != (descriptor, middle)
            or capture.get("before", {}).get(rel) != {
                "sha256": descriptor.get("before_sha256"), "size": descriptor.get("before_size")}):
        raise ProjectionJournalError("BASE_SPLICE_BEFORE_IMAGE_CHANGED")
    backup = transaction_backup_dir(root, str(record.get("transaction_id") or "")) / (
        hashlib.sha256(rel.encode("utf-8")).hexdigest() + ".bin")
    entries = [item for item in record.get("backup_manifest") or []
               if isinstance(item, dict) and item.get("path") == rel]
    if entries != [{"path": rel, "existed": True, "sha256": descriptor["before_sha256"],
                    "backup": root_relative_path(root, str(backup))}]:
        raise ProjectionJournalError("BASE_SPLICE_BACKUP_DESTINATION_CHANGED")
    if not backup.exists():
        try:
            atomic_write_bytes(backup, old, overwrite=False)
        except FileExistsError:
            pass
    if (not backup.is_file() or backup.stat().st_size != descriptor["before_size"]
            or file_sha256(backup) != descriptor["before_sha256"]):
        raise ProjectionJournalError("BASE_SPLICE_FAILURE_ORIGINAL_CHANGED")
    return old


def _checked_append_undo(record, key="append_undo"):
    if key not in record:
        return None
    descriptor = record[key]
    sealed = {k: v for k, v in record.items() if k not in {"record_sha256", "updated_at"}}
    digest = hashlib.sha256(json.dumps(
        sealed, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    if (record.get("state") != "APPLYING" or digest != record.get("record_sha256")
            or not isinstance(descriptor, dict)
            or type(descriptor.get("before_size")) is not int or descriptor["before_size"] < 0):
        raise ProjectionJournalError("APPEND_UNDO_JOURNAL_CHANGED")
    return descriptor


def verify_append_undo_after(root, record):
    """Refuse commit unless the real writer produced each exact signed image."""
    for key, rel in (("append_undo", _APPEND_UNDO_REL), ("base_splice_undo", _BASE_SPLICE_REL)):
        descriptor = _checked_append_undo(record, key)
        if descriptor is None:
            continue
        path = root / rel
        if (not path.is_file() or path.stat().st_size != descriptor["after_size"]
                or file_sha256(path) != descriptor["after_sha256"]):
            raise ProjectionJournalError("TRANSACTION_UNDO_APPLIED_IMAGE_CHANGED:" + rel)


def materialize_append_undo_backup(root, record, before_bytes=None):
    """Retain a verified failure original at the legacy path without changing a seal.

    APPEND_UNDO_V1 explicitly makes backup_manifest.backup the destination for
    failure materialization, not a claim that a complete copy already exists.
    Successful new-card appends retain only the signed prefix/suffix undo.
    Contract splices additionally retain the exact replaced old middle.
    """
    if "base_splice_undo" in record:
        return _materialize_base_splice_backup(root, record, before_bytes)
    descriptor = _checked_append_undo(record)
    if descriptor is None:
        return None
    rel = _APPEND_UNDO_REL
    current = None
    if before_bytes is None:
        current = (root / rel).read_bytes()
        old = current[:descriptor["before_size"]]
    else:
        old = before_bytes.get(rel)
        if not isinstance(old, bytes):
            raise ProjectionJournalError("APPEND_UNDO_BEFORE_IMAGE_MISSING")
    expected = _prepare_append_undo(root, record, {rel: old}, [], replay=True)
    capture = record.get("projection_journal_before") or {}
    if (expected != descriptor
            or capture.get("before", {}).get(rel) != {
                "sha256": descriptor.get("before_sha256"), "size": descriptor.get("before_size")}):
        raise ProjectionJournalError("APPEND_UNDO_BEFORE_IMAGE_CHANGED")
    if current is not None:
        is_before = len(current) == descriptor["before_size"]
        is_after = (len(current) == descriptor["after_size"]
                    and hashlib.sha256(current).hexdigest() == descriptor["after_sha256"])
        if not (is_before or is_after):
            raise ProjectionJournalError("APPEND_UNDO_CURRENT_IMAGE_CHANGED")
    backup = transaction_backup_dir(root, str(record.get("transaction_id") or "")) / (
        hashlib.sha256(rel.encode("utf-8")).hexdigest() + ".bin")
    expected_manifest = [{"path": rel, "existed": True,
                          "sha256": descriptor["before_sha256"],
                          "backup": root_relative_path(root, str(backup))}]
    if record.get("backup_manifest") != expected_manifest:
        raise ProjectionJournalError("APPEND_UNDO_BACKUP_DESTINATION_CHANGED")
    if not backup.exists():
        try:
            atomic_write_bytes(backup, old, overwrite=False)
        except FileExistsError:
            pass
    if (not backup.is_file() or backup.stat().st_size != descriptor["before_size"]
            or file_sha256(backup) != descriptor["before_sha256"]):
        raise ProjectionJournalError("APPEND_UNDO_FAILURE_ORIGINAL_CHANGED")
    return old


def transaction_prepare_journal(
    path: Path,
    root: Path,
    record: dict[str, Any],
    before_bytes: dict[str, Optional[bytes]],
    task_states_before: list[dict[str, str]],
) -> None:
    """Persist the recovery journal before an APPLYING transaction can mutate state."""
    if "append_undo" in record or "base_splice_undo" in record:
        raise ProjectionJournalError("TRANSACTION_UNDO_ALREADY_PREPARED")
    append_undo = _prepare_append_undo(root, record, before_bytes, task_states_before)
    base_splice = _prepare_base_splice(root, record, before_bytes, task_states_before)
    if append_undo is not None:
        record["append_undo"] = append_undo
    if base_splice is not None:
        record["base_splice_undo"] = base_splice[0]
    backup_root = transaction_backup_dir(root, str(record.get("transaction_id") or ""))
    backup_root.mkdir(parents=True, exist_ok=True)
    if base_splice is not None:
        descriptor, middle = base_splice
        middle_path = root / descriptor["old_middle"]["path"]
        if not middle_path.exists():
            atomic_write_bytes(middle_path, middle, overwrite=False)
        if (not middle_path.is_file() or middle_path.stat().st_size != len(middle)
                or file_sha256(middle_path) != descriptor["old_middle"]["sha256"]):
            raise ProjectionJournalError("BASE_SPLICE_MIDDLE_CONFLICT")
    manifest: list[dict[str, Any]] = []
    for rel in sorted(before_bytes):
        old = before_bytes[rel]
        item: dict[str, Any] = {
            "path": rel,
            "existed": old is not None,
            "sha256": hashlib.sha256(old or b"").hexdigest(),
        }
        if old is not None:
            backup = backup_root / (hashlib.sha256(rel.encode("utf-8")).hexdigest() + ".bin")
            if append_undo is None and not (base_splice is not None and rel == _BASE_SPLICE_REL):
                atomic_write_bytes(backup, old)
            item["backup"] = root_relative_path(root, str(backup))
        manifest.append(item)
    record["state"] = "APPLYING"
    record["applying_at"] = now_iso()
    record["backup_manifest"] = manifest
    record["task_states_before"] = task_states_before
    record["journal_sha256"] = hashlib.sha256(
        json.dumps(
            {k: v for k, v in record.items() if k not in {"journal_sha256", "updated_at"}},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    record["updated_at"] = now_iso()
    record["record_sha256"] = hashlib.sha256(
        json.dumps(
            {k: v for k, v in record.items() if k not in {"record_sha256", "updated_at"}},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    atomic_write_json(path, record)


def transaction_receipt_valid(root: Path, record: dict[str, Any]) -> bool:
    receipt_rel = str(record.get("receipt") or ("work/receipts/" + str(record.get("transaction_id") or "") + ".receipt.json")).strip()
    if not receipt_rel:
        return False
    try:
        receipt = root / Path(root_relative_path(root, receipt_rel))
        data = json.loads(receipt.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return False
    return (
        isinstance(data, dict)
        and str(data.get("transaction_id") or "") == str(record.get("transaction_id") or "")
        and str(data.get("state") or "").upper() in {"COMMITTED", "APPLIED"}
        and str(data.get("record_sha256") or "") == str(record.get("record_sha256") or "")
    )


def _finish_projection_journal(root: Path, path: Path, record: dict) -> None:
    capture = record.get("projection_journal_before")
    if capture is None or record.get("projection_journal_completed"):
        return  # Old immutable transactions do not acquire invented provenance.
    state = record.get("state")
    if state == "COMMITTED":
        receipt_path = root / record["receipt"]
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        if not transaction_receipt_valid(root, record):
            raise ValueError("PROJECTION_TRANSACTION_RECEIPT_REQUIRED")
        changed = receipt["files_changed"]
        expected = receipt["ledger_hash_after"]
    elif state == "ROLLED_BACK":
        changed = list(capture["before"])
        expected = {rel: value["sha256"] if value else None for rel, value in capture["before"].items()}
    else:
        raise ValueError("PROJECTION_TRANSACTION_NOT_TERMINAL")
    record["projection_journal_result"] = commit_shared_projection(
        root, capture, changed, outcome=state, expected_after=expected)
    record["projection_journal_completed"] = True
    atomic_write_json(path, record)


def _applied_receipt(root, record, before_bytes, touched, changed, applied_ops, handoff_hash):
    txid = record["transaction_id"]
    applied_at = now_iso()
    receipt_payload = {
        "transaction_id": txid, "state": "COMMITTED", "applied_at": applied_at,
        "task_id": record.get("task_id", ""), "expected_writes": record.get("expected_writes", []),
        "files_changed": changed, "operations_applied": applied_ops,
        "handoff_sha256": handoff_hash or record.get("handoff_sha256", ""),
        "ledger_hash_before": {rel: hashlib.sha256(before_bytes[rel] or b"").hexdigest()
                               for rel in sorted(touched)},
        "ledger_hash_after": {rel: file_sha256(root / Path(rel)) if (root / Path(rel)).is_file() else ""
                              for rel in sorted(touched)},
        "record_sha256": record["record_sha256"],
        "note": "main-coordinator whitelist apply; worker code is never executed",
    }
    return receipt_payload


def restore_projection_bytes(root, before_bytes):
    """Restore exact file before-images while the caller retains its writer authority."""
    for rel, old_bytes in before_bytes.items():
        target = root / Path(rel)
        if old_bytes is None:
            if target.is_file():
                target.unlink()
        else:
            atomic_write_bytes(target, old_bytes)


def restore_transaction_files(root, record):
    """Restore available journal files in their original order, preserving partial-failure semantics."""
    if "append_undo" in record:
        old = materialize_append_undo_backup(root, record)
        restore_projection_bytes(root, {_APPEND_UNDO_REL: old})
        return
    for item in record.get("backup_manifest") or []:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("path") or "")
        if not rel:
            continue
        if rel == _BASE_SPLICE_REL and "base_splice_undo" in record:
            old = materialize_append_undo_backup(root, record)
            restore_projection_bytes(root, {rel: old})
            continue
        if not bool(item.get("existed")):
            restore_projection_bytes(root, {rel: None})
            continue
        backup_rel = str(item.get("backup") or "")
        backup = root / Path(backup_rel) if backup_rel else None
        if backup is not None and backup.is_file():
            restore_projection_bytes(root, {rel: backup.read_bytes()})


def capture_transaction_files(root, record):
    """Capture the canonical files declared by each operation before apply."""
    touched = {
        TRANSACTION_OPERATION_PATHS[kind]
        for kind in TRANSACTION_OPERATION_PATHS
        if any(
            str(op.get("op", op.get("operation", "")) or "").strip().upper() == kind
            for op in record.get("operations") or []
            if isinstance(op, dict)
        )
    }
    if any(str(op.get("op", "")).upper() == "ADD_PROOF_ROUTE"
           for op in record.get("operations", [])):
        touched.add("docs/registry/PROOF_ROUTE_REGISTRY.jsonl")
    before_bytes = {
        rel: (root / Path(rel)).read_bytes() if (root / Path(rel)).is_file() else None
        for rel in touched
    }
    return touched, before_bytes
