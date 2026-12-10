"""Bounded request discovery and immutable Main-owned archive storage.

This module uses only the standard library and neither opens SQLite nor starts a
process.  The Broker calls ``archive_request`` only after committing ingestion
and publishing its durable receipt.  Worker code may discover/read an existing
request and use immutable publication, but never calls the archive writer.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from datetime import datetime, timezone


INBOX_REL = Path("work/build_requests/inbox")
ARCHIVE_REL = Path("work/build_requests/archive")
RECEIPTS_REL = Path("work/receipts")
ARCHIVE_SCHEMA = "BUILD_REQUEST_ARCHIVE_V1"
HOLD_SCHEMA = "BUILD_REQUEST_HOLD_V1"
HOLD_INDEX_SCHEMA = "BUILD_REQUEST_HOLD_INDEX_V1"
REQUEST_ID_RE = re.compile(r"BR-[A-Za-z0-9][A-Za-z0-9_-]{3,79}\Z")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
ACCEPTED = frozenset({"INGESTED", "ALREADY_INGESTED", "COALESCED", "REUSED"})
DISPOSITIONS = ACCEPTED | {"REQUEST_ONLY", "REFUSED"}
MAX_RECORD_BYTES = 16 * 1024 * 1024


class QueueError(ValueError):
    """An immutable queue object is unsafe, missing, or inconsistent."""


def _need(condition, reason):
    if not condition:
        raise QueueError(reason)


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def _plain_path(path, *, create_parent=False):
    """Reject symlinks and Windows junctions, including parent components."""
    path = Path(path).absolute()
    chain = list(reversed(path.parents)) + [path]
    for item in chain:
        try:
            info = item.lstat()
        except FileNotFoundError:
            if create_parent and item != path:
                try:
                    item.mkdir()
                except FileExistsError:
                    pass
                info = item.lstat()
            else:
                continue
        _need(not _reparse(info), "REQUEST_REPARSE_PATH:" + str(item))
        if item != path:
            _need(stat.S_ISDIR(info.st_mode), "REQUEST_PARENT_NOT_DIRECTORY")
    return path


def _root(root):
    value = _plain_path(root)
    _need(value.is_dir(), "REQUEST_ROOT_MISSING")
    return value


def _request_id(value):
    value = str(value)
    _need(REQUEST_ID_RE.fullmatch(value) is not None, "REQUEST_ID_INVALID")
    return value


def _sha(value, label="REQUEST_RAW_SHA256"):
    _need(isinstance(value, str) and SHA_RE.fullmatch(value) is not None,
          label + "_INVALID")
    return value


def _logical_path(root, path):
    path = Path(path)
    _need(".." not in path.parts, "REQUEST_PATH_TRAVERSAL")
    path = path.absolute() if path.is_absolute() else root / path
    _need(path.parent == root / INBOX_REL and path.suffix == ".json",
          "REQUEST_PATH_OUTSIDE_INBOX")
    request_id = _request_id(path.stem)
    return _plain_path(path), request_id


def _pending_path(root, path):
    """A raw pending filename is evidence, not an accepted request identity."""
    path = Path(path)
    _need(".." not in path.parts, "REQUEST_PATH_TRAVERSAL")
    path = path.absolute() if path.is_absolute() else root / path
    _need(path.parent == root / INBOX_REL and path.name.startswith("BR-")
          and path.suffix == ".json", "REQUEST_PATH_OUTSIDE_INBOX")
    return _plain_path(path)


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_bytes(path, max_bytes=MAX_RECORD_BYTES):
    _need(type(max_bytes) is int and max_bytes >= 0, "REQUEST_BYTE_LIMIT_INVALID")
    max_bytes = min(max_bytes, MAX_RECORD_BYTES)
    path = _plain_path(path)
    before = path.lstat()
    _need(stat.S_ISREG(before.st_mode), "REQUEST_NOT_REGULAR_FILE")
    _need(before.st_size <= max_bytes, "REQUEST_RECORD_TOO_LARGE")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        _need(_identity(opened) == _identity(before), "REQUEST_CHANGED_BEFORE_READ")
        raw = stream.read(max_bytes + 1)
        after = os.fstat(stream.fileno())
    _need(len(raw) == before.st_size and _identity(before) == _identity(after)
          and _identity(after) == _identity(path.lstat()), "REQUEST_CHANGED_DURING_READ")
    return raw


def _json_object(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, "REQUEST_DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise QueueError("REQUEST_JSON_INVALID") from exc
    _need(isinstance(value, dict), "REQUEST_JSON_NOT_OBJECT")
    return value


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _json_bytes(payload):
    return (json.dumps(payload, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _same_bytes(old, new, equivalent_json):
    # Python equality conflates True with 1 and 1.0 with 1; JSON receipt
    # identity must retain their distinct types even on formatting-only retry.
    return old == new or (equivalent_json and
                         _json_bytes(_json_object(old)) == _json_bytes(_json_object(new)))


def _sync_parent(path):
    # Windows does not support opening directories through os.open. File bytes
    # are fsynced before their atomic hard-link publication on either platform.
    if os.name == "nt":
        return
    descriptor = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _immutable_bytes(path, raw, *, equivalent_json=False):
    path = _plain_path(path, create_parent=True)
    if path.exists():
        old = _read_bytes(path)
        same = _same_bytes(old, raw, equivalent_json)
        _need(same, "REQUEST_IMMUTABLE_FILE_CONFLICT:" + str(path))
        return False
    descriptor, temporary = tempfile.mkstemp(prefix=".request-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            # link is atomic and fails if the destination already exists. It
            # cannot overwrite a concurrent publisher's receipt or request.
            os.link(temporary, path)
        except FileExistsError:
            old = _read_bytes(path)
            same = _same_bytes(old, raw, equivalent_json)
            _need(same, "REQUEST_IMMUTABLE_FILE_CONFLICT:" + str(path))
            return False
        _sync_parent(path)
        return True
    finally:
        Path(temporary).unlink(missing_ok=True)


def immutable_write_json(path, payload):
    """Atomically publish once; return False for identical existing JSON.

    Different content and unsupported atomic-link filesystems fail closed.
    Existing JSON formatting is preserved on an equivalent retry.
    """
    _need(isinstance(payload, dict), "REQUEST_JSON_NOT_OBJECT")
    return _immutable_bytes(Path(path), _json_bytes(payload), equivalent_json=True)


def pending_paths(root, limit=8):
    """Return at most ``limit`` inbox files without enumerating/sorting history."""
    _need(type(limit) is int and limit >= 0, "REQUEST_LIMIT_INVALID")
    root = _root(root)
    inbox = _plain_path(root / INBOX_REL)
    if not limit or not inbox.exists():
        return []
    result = []
    with os.scandir(inbox) as entries:
        for entry in entries:
            if entry.name.startswith("BR-") and entry.name.endswith(".json"):
                # Include suspicious entries for the normal fail-closed reader;
                # never follow a candidate's symlink during discovery.
                result.append(Path(entry.path))
                if len(result) == limit:
                    break
    return result


def archive_index_path(root, request_id):
    root = _root(root)
    request_id = _request_id(request_id)
    return _plain_path(root / RECEIPTS_REL / ("BUILD_REQUEST-" + request_id + ".archive.json"))


def _receipt_path(root, request_id):
    return _plain_path(root / RECEIPTS_REL / ("BUILD_REQUEST-" + request_id + ".ingest.json"))


def _month(receipt):
    stamp = receipt.get("ingested_at")
    _need(isinstance(stamp, str), "REQUEST_INGESTION_TIME_MISSING")
    try:
        parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise QueueError("REQUEST_INGESTION_TIME_INVALID") from exc
    _need(parsed.tzinfo is not None, "REQUEST_INGESTION_TIME_NOT_UTC_BOUND")
    return parsed.astimezone(timezone.utc).strftime("%Y%m")


def _status_group(value):
    _need(isinstance(value, str) and value in DISPOSITIONS, "REQUEST_INGESTION_STATUS_INVALID")
    return "ACCEPTED" if value in ACCEPTED else value


def _receipt(root, request_id):
    path = _receipt_path(root, request_id)
    raw = _read_bytes(path)
    value = _json_object(raw)
    _need(value.get("schema_version") == "BUILD_REQUEST_INGESTION_V1"
          and value.get("request_id") == request_id, "REQUEST_INGESTION_RECEIPT_IDENTITY")
    _status_group(value.get("status"))
    _month(value)
    return value, raw


def _archive_path(root, request_id, receipt):
    return _plain_path(root / ARCHIVE_REL / _month(receipt) / (request_id + ".json"))


def _verified_index(root, request_id, max_bytes=MAX_RECORD_BYTES):
    index = _json_object(_read_bytes(archive_index_path(root, request_id)))
    _need(index.get("schema_version") == ARCHIVE_SCHEMA
          and index.get("request_id") == request_id, "REQUEST_ARCHIVE_INDEX_IDENTITY")
    receipt, receipt_raw = _receipt(root, request_id)
    target = _archive_path(root, request_id, receipt)
    expected_original = (INBOX_REL / (request_id + ".json")).as_posix()
    _need(index.get("original_path") == expected_original
          and index.get("archive_path") == target.relative_to(root).as_posix()
          and index.get("ingestion_receipt_path") == _receipt_path(root, request_id).relative_to(root).as_posix(),
          "REQUEST_ARCHIVE_INDEX_PATH")
    _need(index.get("ingestion_receipt_sha256") == _digest(receipt_raw)
          and index.get("request_sha256") == str(receipt.get("request_sha256") or "")
          and index.get("status") == receipt.get("status")
          and index.get("build_id") == str(receipt.get("build_id") or ""),
          "REQUEST_ARCHIVE_RECEIPT_CHANGED")
    if receipt.get("raw_sha256") is not None:
        _need(index.get("raw_sha256") == receipt["raw_sha256"], "REQUEST_ARCHIVE_RAW_BINDING")
    raw = _read_bytes(target, max_bytes)
    _need(type(index.get("bytes")) is int and len(raw) == index["bytes"]
          and _digest(raw) == _sha(index.get("raw_sha256")), "REQUEST_ARCHIVE_BYTES_CHANGED")
    return target, index


def resolve_request_path(root, original_inbox_path, *, max_bytes=MAX_RECORD_BYTES):
    """Resolve only a canonical logical inbox path, never arbitrary archives."""
    root = _root(root)
    path, request_id = _logical_path(root, original_inbox_path)
    index_path = archive_index_path(root, request_id)
    if index_path.exists():
        target, index = _verified_index(root, request_id, max_bytes)
        if path.exists():
            _need(_digest(_read_bytes(path, max_bytes)) == index["raw_sha256"],
                  "REQUEST_RECREATED_WITH_DIFFERENT_BYTES")
        return target
    if held_request(root, request_id) is not None:
        raise QueueError("REQUEST_ID_HELD:" + request_id)
    # A missing index is deliberately not repaired by a Worker. Main can
    # complete an interrupted archive using the fixed receipt month and ID.
    if not path.exists():
        raise FileNotFoundError(2, "REQUEST_MISSING_OR_ARCHIVE_PENDING", str(path))
    _read_bytes(path, max_bytes)
    return path


def read_request_bytes(root, original_inbox_path, *, max_bytes=MAX_RECORD_BYTES):
    """Return a bounded, identity-checked snapshot for parsing and hashing."""
    root = _root(root)
    logical, request_id = _logical_path(root, original_inbox_path)
    actual = resolve_request_path(root, logical, max_bytes=max_bytes)
    raw = _read_bytes(actual, max_bytes)
    if archive_index_path(root, request_id).exists():
        target, index = _verified_index(root, request_id, max_bytes)
        _need(actual == target and _digest(raw) == index["raw_sha256"],
              "REQUEST_CHANGED_AFTER_RESOLUTION")
    return raw


def read_pending_bytes(root, path):
    """Read actual bounded inbox bytes for Main's capture, never an archive.

    Malformed BR-*.json names can be captured as failed evidence. Symlinks,
    junctions, traversal, nonregular files, and oversized records still refuse.
    """
    root = _root(root)
    return _read_bytes(_pending_path(root, path))


def read_json(path):
    """Read bounded immutable queue evidence, rejecting duplicate JSON keys."""
    return _json_object(_read_bytes(path))


def _validate_result(result, request_id, receipt, expected_raw_sha256):
    _need(isinstance(result, dict), "REQUEST_ARCHIVE_RESULT_INVALID")
    group = _status_group(result.get("status"))
    _need(result.get("request_id") in ({request_id, ""} if group == "REFUSED" else {request_id}),
          "REQUEST_ARCHIVE_RESULT_IDENTITY")
    _need(group == _status_group(receipt.get("status"))
          and str(result.get("build_id") or "") == str(receipt.get("build_id") or "")
          and str(result.get("request_sha256") or "") == str(receipt.get("request_sha256") or ""),
          "REQUEST_ARCHIVE_RESULT_RECEIPT_MISMATCH")
    if group == "REFUSED":
        _need(receipt.get("raw_sha256") == expected_raw_sha256,
              "REQUEST_REFUSAL_RAW_BINDING_REQUIRED")
        _need(str(result.get("reason") or "") == str(receipt.get("reason") or ""),
              "REQUEST_REFUSAL_REASON_MISMATCH")
    else:
        _sha(str(receipt.get("request_sha256") or ""), "REQUEST_PAYLOAD_SHA256")
        if receipt.get("raw_sha256") is not None:
            _need(receipt["raw_sha256"] == expected_raw_sha256, "REQUEST_RECEIPT_RAW_MISMATCH")


def _retire_inbox(path, expected_raw_sha256):
    """Remove only verified bytes; preserve/restore a raced replacement."""
    if not path.exists():
        return
    _plain_path(path)
    descriptor, holding_name = tempfile.mkstemp(prefix=".request-retiring-", dir=path.parent)
    os.close(descriptor)
    holding = Path(holding_name)
    try:
        os.replace(path, holding)  # Replaces only our own empty reservation.
    except FileNotFoundError:
        holding.unlink(missing_ok=True)
        return
    try:
        same = _digest(_read_bytes(holding)) == expected_raw_sha256
    except (OSError, ValueError):
        same = False
    if not same:
        # Never discard the unexpectedly moved evidence. Best-effort restore
        # uses no-overwrite link; the holding path remains in either outcome.
        try:
            if not _reparse(holding.lstat()):
                os.link(holding, path)
        except OSError:
            pass
        raise QueueError("REQUEST_CHANGED_BEFORE_RETIRE;EVIDENCE=" + str(holding))
    holding.unlink()
    _sync_parent(path)


def archive_request(root, path, result, expected_raw_sha256):
    """Main post-commit archive, idempotent across partial publication failures.

    The durable ingestion receipt is required before any queue file is moved.
    A conflicting receipt/index/archive never overwrites prior evidence. A
    refused mutation of an already archived ID remains in the inbox as HOLD.
    """
    root = _root(root)
    path, request_id = _logical_path(root, path)
    expected_raw_sha256 = _sha(expected_raw_sha256)
    receipt, receipt_raw = _receipt(root, request_id)
    _validate_result(result, request_id, receipt, expected_raw_sha256)
    index_path = archive_index_path(root, request_id)
    if index_path.exists():
        _target, index = _verified_index(root, request_id)
        _need(index["raw_sha256"] == expected_raw_sha256, "REQUEST_ARCHIVED_ID_CONFLICT")
        _retire_inbox(path, expected_raw_sha256)
        return index
    target = _archive_path(root, request_id, receipt)
    # Copy-first publication leaves the inbox intact if archive/index creation
    # fails. Missing-source recovery only reads the deterministic target.
    raw = _read_bytes(path if path.exists() else target)
    _need(_digest(raw) == expected_raw_sha256, "REQUEST_CHANGED_BEFORE_ARCHIVE")
    if _status_group(receipt["status"]) != "REFUSED":
        payload = _json_object(raw)
        _need(payload.get("request_id") == request_id
              and payload.get("request_sha256") == receipt["request_sha256"],
              "REQUEST_ARCHIVE_PAYLOAD_BINDING")
    _immutable_bytes(target, raw)
    index = {
        "schema_version": ARCHIVE_SCHEMA, "request_id": request_id,
        "request_sha256": str(receipt.get("request_sha256") or ""),
        "raw_sha256": expected_raw_sha256, "bytes": len(raw),
        "original_path": path.relative_to(root).as_posix(),
        "archive_path": target.relative_to(root).as_posix(),
        "ingestion_receipt_path": _receipt_path(root, request_id).relative_to(root).as_posix(),
        "ingestion_receipt_sha256": _digest(receipt_raw),
        "status": receipt["status"], "build_id": str(receipt.get("build_id") or ""),
    }
    immutable_write_json(index_path, index)
    _verified_index(root, request_id)
    _retire_inbox(path, expected_raw_sha256)
    return index


def _hold_subject(name):
    _need(isinstance(name, str) and name.startswith("BR-") and name.endswith(".json")
          and Path(name).name == name and "/" not in name and "\\" not in name,
          "REQUEST_HOLD_FILENAME_INVALID")
    request_id = name[:-5] if REQUEST_ID_RE.fullmatch(name[:-5]) else ""
    return request_id or "invalid-" + _digest(name.encode("utf-8")), request_id


def _hold_locator(root, subject):
    return _plain_path(root / RECEIPTS_REL / ("BUILD_REQUEST-" + subject + ".hold.json"))


def hold_index_path(root, request_id):
    """Return the permanent refusal locator for one valid request ID."""
    return _hold_locator(_root(root), _request_id(request_id))


def _hold_decision_path(root, subject, raw_sha256):
    return _plain_path(root / RECEIPTS_REL /
                       ("BUILD_REQUEST-" + subject + ".hold-" + raw_sha256 + ".json"))


def _held_target(root, subject, raw_sha256, held_at):
    month = _month({"ingested_at": held_at})
    return _plain_path(root / ARCHIVE_REL / month / "held" / subject / (raw_sha256 + ".json"))


def _verified_hold_decision(root, subject, raw_sha256, *, filename=None):
    decision_path = _hold_decision_path(root, subject, _sha(raw_sha256))
    decision_raw = _read_bytes(decision_path)
    record = _json_object(decision_raw)
    name = record.get("filename")
    actual_subject, request_id = _hold_subject(name)
    _need(actual_subject == subject and (filename is None or name == filename)
          and record.get("schema_version") == HOLD_SCHEMA
          and record.get("request_id") == request_id
          and record.get("subject") == subject
          and record.get("status") == "HOLD"
          and record.get("build_accepted") is False,
          "REQUEST_HOLD_DECISION_IDENTITY")
    _need(isinstance(record.get("reason"), str) and bool(record["reason"].strip())
          and record.get("raw_sha256") == raw_sha256
          and record.get("filename_sha256") == _digest(name.encode("utf-8"))
          and record.get("original_path") == (INBOX_REL / name).as_posix(),
          "REQUEST_HOLD_DECISION_BINDING")
    target = _held_target(root, subject, raw_sha256, record.get("held_at"))
    _need(record.get("archive_path") == target.relative_to(root).as_posix(),
          "REQUEST_HOLD_ARCHIVE_PATH")
    raw = _read_bytes(target)
    _need(type(record.get("bytes")) is int and record["bytes"] == len(raw)
          and _digest(raw) == raw_sha256, "REQUEST_HOLD_ARCHIVE_CHANGED")
    return record, decision_raw


def _verified_hold_locator(root, subject):
    locator = _json_object(_read_bytes(_hold_locator(root, subject)))
    raw_sha256 = _sha(locator.get("raw_sha256"))
    record, decision_raw = _verified_hold_decision(root, subject, raw_sha256)
    _need(locator.get("schema_version") == HOLD_INDEX_SCHEMA
          and locator.get("subject") == subject
          and locator.get("request_id") == record["request_id"]
          and locator.get("decision_path") == _hold_decision_path(root, subject, raw_sha256).relative_to(root).as_posix()
          and locator.get("decision_sha256") == _digest(decision_raw),
          "REQUEST_HOLD_LOCATOR_CHANGED")
    return record


def held_request(root, request_id):
    """Read/verify first held evidence, or None; never grants build admission."""
    root = _root(root)
    request_id = _request_id(request_id)
    if not _hold_locator(root, request_id).exists():
        return None
    return _verified_hold_locator(root, request_id)


def _publish_hold_decision(root, path, subject, request_id, reason, raw_sha256):
    decision_path = _hold_decision_path(root, subject, raw_sha256)
    if decision_path.exists():
        return _verified_hold_decision(root, subject, raw_sha256, filename=path.name)
    raw = _read_bytes(path)
    _need(_digest(raw) == raw_sha256, "REQUEST_CHANGED_BEFORE_HOLD")
    held_at = datetime.now(timezone.utc).isoformat()
    target = _held_target(root, subject, raw_sha256, held_at)
    _immutable_bytes(target, raw)
    record = {
        "schema_version": HOLD_SCHEMA, "status": "HOLD", "build_accepted": False,
        "subject": subject, "request_id": request_id, "filename": path.name,
        "filename_sha256": _digest(path.name.encode("utf-8")),
        "reason": reason, "held_at": held_at, "raw_sha256": raw_sha256,
        "bytes": len(raw), "original_path": path.relative_to(root).as_posix(),
        "archive_path": target.relative_to(root).as_posix(),
    }
    immutable_write_json(decision_path, record)
    return _verified_hold_decision(root, subject, raw_sha256, filename=path.name)


def hold_request(root, path, reason, expected_raw_sha256):
    """Main-only: retain exact rejected bytes, then release their inbox slot.

    Per-raw decisions retain every differing input. The first ID locator is
    immutable and can only refuse future Worker publication, never authorize a
    build. Historical ingestion receipts and accepted archive indexes are not
    read or rewritten. Invalid filenames have only a name-hash evidence key.
    """
    root = _root(root)
    path = _pending_path(root, path)
    raw_sha256 = _sha(expected_raw_sha256)
    _need(isinstance(reason, str) and bool(reason.strip()), "REQUEST_HOLD_REASON_REQUIRED")
    subject, request_id = _hold_subject(path.name)
    locator_path = _hold_locator(root, subject)
    if locator_path.exists():
        _verified_hold_locator(root, subject)
    record, decision_raw = _publish_hold_decision(
        root, path, subject, request_id, reason, raw_sha256)
    if not locator_path.exists():
        locator = {
            "schema_version": HOLD_INDEX_SCHEMA, "subject": subject,
            "request_id": request_id, "raw_sha256": raw_sha256,
            "decision_path": _hold_decision_path(root, subject, raw_sha256).relative_to(root).as_posix(),
            "decision_sha256": _digest(decision_raw),
        }
        immutable_write_json(locator_path, locator)
    _verified_hold_locator(root, subject)
    _retire_inbox(path, raw_sha256)
    return record
