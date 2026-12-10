"""Immutable Worker build-request protocol and archive-aware record reader.

This module owns only existing request paths, canonical JSON digests, schema
checks and bounded file reads. It does not submit messages, issue or renew leases,
write SQLite, choose scheduling policy, or authorize execution. Main must still
join the real task, lease and immutable submission evidence before admission.
"""
from __future__ import annotations

import build_request_queue as request_queue
from core import (
    Any,
    BUILD_ALLOWED_ROOT_DIRS,
    BUILD_INTENT_KINDS,
    BUILD_MODULE_RE,
    BUILD_REQUEST_FORBIDDEN_FIELDS,
    BUILD_REQUEST_ID_RE,
    BUILD_REQUEST_SCHEMA_REL,
    BUILD_REQUEST_SCHEMA_VERSION,
    COORD_LIVE_ROOT,
    Optional,
    Path,
    WORKER_BUILD_INBOX_REL,
    WORKER_BUILD_RECEIPT_DIR_REL,
    WORKER_REQUEST_KINDS,
    WORKER_RESOURCE_FORBIDDEN_FIELDS,
    file_sha256,
    git_head_or_fingerprint,
    hashlib,
    hmac,
    json,
    jsonschema,
    norm_path,
    os,
    re,
)


def build_request_inbox(root: Path) -> Path:
    return Path(root) / WORKER_BUILD_INBOX_REL

def build_request_receipt_path(root: Path, request_id: str, suffix: str = "submit") -> Path:
    safe = str(request_id or "").strip()
    if not BUILD_REQUEST_ID_RE.fullmatch(safe):
        raise ValueError("invalid_build_request_id")
    return Path(root) / WORKER_BUILD_RECEIPT_DIR_REL / f"BUILD_REQUEST-{safe}.{suffix}.json"

def build_request_canonical_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Return the request fields covered by the immutable request digest."""
    return {
        key: payload.get(key)
        for key in (
            "schema_version", "request_id", "task_id", "run_id", "worker_id",
            "lease_id", "build_kind", "target", "reason",
            "priority", "source_fingerprint", "expected_artifact", "created_at",
        )
    }

def build_request_digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(
        build_request_canonical_payload(payload),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def build_request_schema_errors(payload: Any, root: Optional[Path] = None) -> list[str]:
    if not isinstance(payload, dict):
        return ["REQUEST_NOT_OBJECT"]
    errors: list[str] = []
    schema_path = Path(root or COORD_LIVE_ROOT) / BUILD_REQUEST_SCHEMA_REL
    # A bundle/synthetic root can have its own copy; callers that need exact
    # root provenance pass the path through the lightweight checks below too.
    if jsonschema is not None and schema_path.is_file():
        try:
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            validator = jsonschema.Draft202012Validator(schema)
            for error in validator.iter_errors(payload):
                loc = ".".join(str(part) for part in error.absolute_path)
                errors.append(f"{loc or 'request'}:{error.message}")
        except Exception as exc:
            errors.append(f"SCHEMA_VALIDATOR_ERROR:{type(exc).__name__}")
    else:
        required = {
            "schema_version", "request_id", "task_id", "run_id", "worker_id",
            "lease_id", "build_kind", "target", "reason",
            "priority", "source_fingerprint", "expected_artifact", "created_at",
            "request_sha256",
        }
        errors.extend(f"MISSING_FIELD:{key}" for key in sorted(required - set(payload)))
    if str(payload.get("schema_version") or "") != BUILD_REQUEST_SCHEMA_VERSION:
        errors.append("SCHEMA_VERSION_INVALID")
    if not BUILD_REQUEST_ID_RE.fullmatch(str(payload.get("request_id") or "")):
        errors.append("REQUEST_ID_INVALID")
    if str(payload.get("build_kind") or "").upper() not in WORKER_REQUEST_KINDS:
        errors.append("BUILD_KIND_INVALID")
    try:
        priority = int(payload.get("priority"))
    except (TypeError, ValueError):
        priority = -1
    if not 0 <= priority <= 9:
        errors.append("PRIORITY_INVALID")
    for key in BUILD_REQUEST_FORBIDDEN_FIELDS:
        if key in payload:
            errors.append(f"WORKER_BUILD_COMMAND_FORBIDDEN:{key}")
    for key in WORKER_RESOURCE_FORBIDDEN_FIELDS:
        if key in payload:
            errors.append(f"WORKER_RESOURCE_CLASS_FORBIDDEN:{key}")
    supplied = str(payload.get("request_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", supplied):
        errors.append("REQUEST_SHA256_INVALID")
    elif not hmac.compare_digest(supplied, build_request_digest(payload)):
        errors.append("BUILD_REQUEST_MUTATED_AFTER_VALIDATION")
    return sorted(set(errors))

def read_build_request_file(root: Path, path: Path) -> tuple[dict[str, Any], str, list[str]]:
    """Read the logical inbox identity, resolving a Main-authenticated archive."""
    root = Path(root).resolve()
    try:
        rel = path.resolve().relative_to(build_request_inbox(root).resolve()).as_posix()
    except ValueError:
        return {}, "", ["REQUEST_PATH_OUTSIDE_INBOX"]
    if not rel or "/" in rel or not rel.endswith(".json"):
        return {}, "", ["REQUEST_PATH_INVALID"]
    try:
        raw = request_queue.read_request_bytes(root, path)
        payload = json.loads(raw.decode("utf-8"))
    except request_queue.QueueError as exc:
        return {}, "", ["REQUEST_ARCHIVE_INVALID:" + str(exc)]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {}, "", [f"REQUEST_JSON_INVALID:{type(exc).__name__}"]
    errors = build_request_schema_errors(payload, root)
    if isinstance(payload, dict):
        request_id = str(payload.get("request_id") or "")
        if path.stem != request_id:
            errors.append("REQUEST_FILENAME_ID_MISMATCH")
    else:
        request_id = ""
    return (payload if isinstance(payload, dict) else {}), request_id, sorted(set(errors))

def _build_target_raw_is_safe(raw: str) -> bool:
    token = str(raw or "").strip()
    if not token or "\x00" in token:
        return False
    normalized = token.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:/", normalized):
        return False
    return ".." not in normalized.split("/")

def _build_allowed_file(root: Path, rel: str) -> tuple[Optional[Path], str]:
    if not _build_target_raw_is_safe(rel):
        return None, "BUILD_TARGET_PATH_FORBIDDEN"
    normalized = norm_path(rel)
    parts = [part for part in normalized.split("/") if part]
    if not parts:
        return None, "BUILD_TARGET_EMPTY"
    if len(parts) > 1 and parts[0] not in BUILD_ALLOWED_ROOT_DIRS:
        return None, "BUILD_TARGET_DIRECTORY_FORBIDDEN"
    if not normalized.lower().endswith(".lean"):
        return None, "BUILD_TARGET_EXTENSION_FORBIDDEN"
    candidate = root / Path(*parts)
    try:
        resolved = candidate.resolve(strict=True)
        root_resolved = root.resolve(strict=True)
        resolved.relative_to(root_resolved)
    except (OSError, RuntimeError, ValueError):
        return None, "BUILD_TARGET_OUTSIDE_OR_MISSING"
    if not resolved.is_file():
        return None, "BUILD_TARGET_NOT_FILE"
    # The resolved path is the command target.  A symlink is acceptable only
    # when resolution remains inside the repository and the allowlisted tree.
    resolved_rel = resolved.relative_to(root.resolve()).as_posix()
    if len(resolved_rel.split("/")) > 1 and resolved_rel.split("/", 1)[0] not in BUILD_ALLOWED_ROOT_DIRS:
        return None, "BUILD_TARGET_DIRECTORY_FORBIDDEN"
    return resolved, ""

def validate_build_target(
    root: Path, build_kind: str, target: str
) -> tuple[bool, str, str, Optional[Path]]:
    """Validate a declarative target and return its canonical repo-relative form."""
    root = Path(root).resolve()
    kind = str(build_kind or "").strip().upper()
    raw = str(target or "").strip()
    if kind not in BUILD_INTENT_KINDS:
        return False, "BUILD_KIND_INVALID", "", None
    if kind == "LEAN_FILE":
        path, reason = _build_allowed_file(root, raw)
        if path is None:
            return False, reason, "", None
        return True, "", path.relative_to(root).as_posix(), path
    if kind == "LAKE_PROJECT_CHECK":
        if raw:
            return False, "PROJECT_CHECK_TARGET_MUST_BE_EMPTY", "", None
        return True, "", "", root
    if not BUILD_MODULE_RE.fullmatch(raw):
        return False, "LAKE_MODULE_GRAMMAR_INVALID", "", None
    parts = raw.split(".")
    candidate = root / (Path(*parts).with_suffix(".lean"))
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root.resolve(strict=True))
    except (OSError, RuntimeError, ValueError):
        return False, "LAKE_MODULE_NOT_IN_PROJECT", "", None
    rel = resolved.relative_to(root).as_posix()
    if len(rel.split("/")) > 1 and rel.split("/", 1)[0] not in BUILD_ALLOWED_ROOT_DIRS:
        return False, "LAKE_MODULE_DIRECTORY_FORBIDDEN", "", None
    if not resolved.is_file() or not rel.lower().endswith(".lean"):
        return False, "LAKE_MODULE_NOT_IN_PROJECT", "", None
    return True, "", raw, resolved

def source_fingerprint_for_intent(root: Path, build_kind: str, validated_target: str) -> str:
    kind = str(build_kind or "").upper()
    if kind == "LAKE_PROJECT_CHECK":
        return git_head_or_fingerprint(Path(root))
    path: Optional[Path]
    if kind == "LEAN_FILE":
        path = Path(root) / Path(str(validated_target).replace("/", os.sep))
    elif kind == "LAKE_MODULE":
        ok, _reason, _target, path = validate_build_target(root, kind, validated_target)
        if not ok:
            return ""
    else:
        return ""
    try:
        return file_sha256(path) if path is not None and path.is_file() else ""
    except OSError:
        return ""
