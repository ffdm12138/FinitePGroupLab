"""Exact runtime inputs and fingerprints; no launch or ledger mutation."""
from __future__ import annotations

from build_intent_policy import (
    _DIRECT_LEAF_TAG,
    _direct_leaf_target,
    _recorded_build_policy,
)
from build_neg_cache import BuildFingerprintError
from self0_execution_contract import _SELF0_TARGET, _self0_command
from p02_four_parent_runner_r12121 import _self0_api
from core import (
    Any,
    BUILD_COMMAND_TEMPLATE_VERSION,
    BUILD_INTENT_KINDS,
    BUILD_TRIGGER_TYPES,
    Optional,
    Path,
    PolicyError,
    Sequence,
    TIMEOUT_FAIL,
    emit_err,
    json,
    sqlite3,
    sys,
)
import full_build_guard_r12 as scope_guard
from build_records import (
    canonical_build_intent_key,
    newer_successor_build,
    parse_build_argv,
    stored_build_target,
)
import fresh_full_tree as tree
import generation_recovery as recovery
import build_neg_cache as bnc
from fresh_artifact import (
    FRESH_KIND,
    FRESH_TAG,
    fresh_fingerprint,
    fresh_fingerprint_is_bound,
    fresh_source_fingerprint,
    validate_fresh_target,
)
from basis_replay import (
    REPLAY_KIND,
    REPLAY_TAG,
    load_asset,
    replay_fingerprint,
    replay_source_fingerprint,
    validate_replay_target,
)
import build_runner as api
import scoped_native_execution
import owned_job_production_protocol as protocol
from build_request_protocol import (
    source_fingerprint_for_intent,
    validate_build_target,
)
from build_task_scope import (
    SCIENCE_TASK,
    science_build_scope as r128_science_build_scope,
    task_scope_allows_build,
)
import certification_scope as leaf_scope

def direct_leaf_provider():
    r126=sys.modules.get("paid_batch_binding_r126")
    if r126 is not None and r126.active():
        return api._r126_broker_binding().producer()
    return scoped_native_execution

def fingerprint_is_bound(fp: str, root=None) -> bool:
    try:
        payload = json.loads(fp)
    except (TypeError, ValueError):
        return False
    if not isinstance(payload, dict):
        return False
    argv = payload.get("argv")
    if not isinstance(argv, list):
        return False
    if argv[:1] == [recovery.RECOVERY_TAG]:
        return recovery.recovery_fingerprint_is_bound(payload)
    if argv[:1] == [tree.TREE_TAG]:
        return tree.tree_fingerprint_is_bound(payload)
    if _self0_command(argv):
        return root is not None and _self0_api(root).fingerprint_bound(payload, root)
    if argv[:1] == [_DIRECT_LEAF_TAG]:
        return scope_guard.native_command(argv,root) and bool(direct_leaf_provider().fingerprint_bound(payload,root))
    if argv[:1] == [FRESH_TAG]:
        return fresh_fingerprint_is_bound(payload)
    if argv[:1] == [REPLAY_TAG]:
        return (isinstance(payload.get("basis_snapshot"), dict)
                and bool(payload["basis_snapshot"].get("snapshot_sha256"))
                and isinstance(payload.get("toolchain_identity"), dict)
                and bool(payload.get("adapter_sha256"))
                and bool(payload.get("runner_sha256")))
    return bnc.ordinary_content_fingerprint_bound(payload)

def content_fingerprint_for_build(
    root: Path,
    cls: str,
    argv: Sequence[str],
    target: str = "",
) -> tuple[str, str]:
    """Return a real producer result or fail closed with the original cause."""
    try:
        if list(argv) == [recovery.RECOVERY_TAG, target]:
            if str(cls).upper() != "B3":
                raise BuildFingerprintError("GENERATION_RECOVERY_B3_REQUIRED")
            key, raw = recovery.recovery_fingerprint(root, target)
        elif list(argv) == [tree.TREE_TAG, target]:
            if str(cls).upper() != "B3":
                raise BuildFingerprintError("FRESH_TREE_B3_REQUIRED")
            key, raw = tree.tree_fingerprint(root, target)
        elif _self0_command(argv):
            if cls != "B2" or target != _SELF0_TARGET:
                raise BuildFingerprintError("SELF0_V4:B2_ONLY")
            key, raw = _self0_api(root).fingerprint(root, target)
        elif scope_guard.native_command(list(argv),root) and argv[1] == target:
            if cls != "B2":
                raise BuildFingerprintError("SCOPED_NATIVE_LEAF_B2_REQUIRED")
            key, raw = direct_leaf_provider().fingerprint(root, target)
        elif list(argv) == [FRESH_TAG, target]:
            key, raw = fresh_fingerprint(root, target)
        elif list(argv) == [REPLAY_TAG, target]:
            key, raw = replay_fingerprint(root, target)
        else:
            if bnc is None:
                raise BuildFingerprintError("producer_missing")
            key, raw = bnc.ordinary_content_fingerprint(root, cls, argv, target)
        if (not isinstance(key, str) or not key
                or not isinstance(raw, str) or not fingerprint_is_bound(raw,root)):
            raise BuildFingerprintError("producer_result_unbound")
        return key, raw
    except BuildFingerprintError:
        raise
    except Exception as exc:
        raise BuildFingerprintError(
            "BUILD_FINGERPRINT_UNAVAILABLE:" + type(exc).__name__ + ":" + str(exc)
        ) from exc

def observe_job_fingerprint(root: Path, row: sqlite3.Row) -> tuple[str, str, str]:
    """Preserve an observation error without turning it into a usable key."""
    try:
        key, fingerprint = current_job_fingerprint(root, row)
        if not key or not fingerprint_is_bound(fingerprint,root):
            raise BuildFingerprintError("current_result_unbound")
        return key, fingerprint, ""
    except Exception as exc:
        error = type(exc).__name__ + ":" + str(exc)
        emit_err("BUILD_FINGERPRINT_UNAVAILABLE=" + error)
        return "", "", error

def current_job_fingerprint(root: Path, row: sqlite3.Row) -> tuple[str, str]:
    argv = parse_build_argv(row)
    target = stored_build_target(row)
    return content_fingerprint_for_build(root, str(row["class"] or ""), argv, target)

def revalidate_build_job(
    conn: sqlite3.Connection, root: Path, row: sqlite3.Row
) -> Optional[str]:
    """Refuse absent/failed bindings as well as changed execution inputs."""
    stored_key = str(row["content_key"] or "")
    stored_fp = str(row["content_fingerprint"] or "")
    if not stored_key or not fingerprint_is_bound(stored_fp,root):
        emit_err("BUILD_FINGERPRINT_UNAVAILABLE=admission_binding_missing")
        return "STALE_INPUT"
    now_key, now_fp, error = observe_job_fingerprint(root, row)
    if error:
        return "STALE_INPUT"
    if now_key == stored_key and now_fp == stored_fp:
        return None
    return "SUPERSEDED" if newer_successor_build(conn, row) else "STALE_INPUT"

def ordinary_runtime(root: Path):
    """Load only the matching local runner's pure schema/persistence helpers."""
    expected = Path(root).resolve() / "tools/coordinator/build_runner.py"
    if (Path(api.__file__).resolve() != expected
            or expected != Path(__file__).resolve().with_name("build_runner.py")
            or api.ORDINARY_LEAN_MODE != "BUILD_RUNNER_ORDINARY_LEAN_V2"):
        raise PolicyError("ORDINARY_LEAN_V2:RUNNER_HELPER_ORIGIN")
    return api

def owned_runtime(root: Path):
    """Load only the installed, versioned synchronous production bridge."""
    api = ordinary_runtime(root)
    if (getattr(api, "OWNED_LEAN_MODE", None) != "BUILD_RUNNER_ORDINARY_LEAN_V3"
            or Path(protocol.__file__).resolve() != root.resolve() /
                "tools/coordinator/owned_job_production_protocol.py"
            or protocol.SCHEMA != "OWNED_JOB_PRODUCTION_PROTOCOL_V1"):
        raise PolicyError("ORDINARY_LEAN_V3:VERSIONED_PRODUCTION_BRIDGE_REQUIRED")
    return api, protocol

def fingerprint_payload(fp: Any) -> dict[str, Any]:
    if isinstance(fp, dict):
        return fp
    if isinstance(fp, str) and fp.strip():
        try:
            loaded = json.loads(fp)
        except json.JSONDecodeError:
            return {}
        if isinstance(loaded, dict):
            return loaded
    return {}

def main_build_target(root: Path, kind: str, target: str, *, card=None, recipe=None) -> tuple[bool, str, str, Optional[Path]]:
    reason = leaf_scope.intent_reason(root, kind, target, card=card, recipe=recipe)
    if reason:
        return False, reason, "", None
    if kind == recovery.RECOVERY_KIND:
        return recovery.validate_recovery_target(root, target)
    if kind == tree.TREE_KIND:
        return tree.validate_tree_target(root, target)
    if _direct_leaf_target(kind, target):
        return (_self0_api(root) if target == _SELF0_TARGET else direct_leaf_provider()).target_check(root, target)
    if kind == FRESH_KIND:
        return validate_fresh_target(root, target)
    return validate_replay_target(root, target) if kind == REPLAY_KIND else validate_build_target(root, kind, target)

def main_source_fingerprint(root: Path, kind: str, target: str) -> str:
    if kind == recovery.RECOVERY_KIND:
        return recovery.recovery_source_fingerprint(root, target)
    if kind == tree.TREE_KIND:
        return tree.tree_source_fingerprint(root, target)
    if _direct_leaf_target(kind, target):
        direct = _self0_api(root) if target == _SELF0_TARGET else direct_leaf_provider()
        good, reason, _, _ = direct.target_check(root, target)
        if not good:
            raise ValueError(reason)
        return direct.pub.SOURCE if target == _SELF0_TARGET else direct.source_digest(target,root)
    if kind == FRESH_KIND:
        return fresh_source_fingerprint(root, target)
    return replay_source_fingerprint(root, target) if kind == REPLAY_KIND else source_fingerprint_for_intent(root, kind, target)

def main_task_scope(root: Path, task: sqlite3.Row, target: str, kind: str) -> bool:
    if SCIENCE_TASK.fullmatch(str(task["task_id"] or "")):
        return r128_science_build_scope(task, target, kind)
    if kind == recovery.RECOVERY_KIND:
        return recovery.is_recovery_target(target) and all(task_scope_allows_build(task, item["module"], "LAKE_MODULE")
                   for item in recovery.load_recovery_manifest(root.resolve(), target)["expected_sources"])
    if kind == tree.TREE_KIND:
        return target == tree.TREE_TARGET and all(task_scope_allows_build(task, item["module"], "LAKE_MODULE")
                   for item in tree.load_tree_plan(root.resolve())["sources"])
    if kind == REPLAY_KIND:
        return all(task_scope_allows_build(task, module, "LAKE_MODULE")
                   for module in load_asset(root, target)["contract"]["modules"])
    return task_scope_allows_build(task, target, kind)

def recorded_failed_lean_file_policy(root: Path, row: sqlite3.Row, task: sqlite3.Row):
    """Reconstruct an old B1 failure for lock recovery without authorizing a new build."""
    if (row["state"] != "FAILED" or row["exit_code"] not in {-9, TIMEOUT_FAIL}
            or row["build_kind"] != "LEAN_FILE" or row["class"] != "B1" or row["tokens"] != 0):
        return None, "RECOVERY_REQUIRES_TERMINAL_B1_LEAN_FILE"
    return checked_intent_policy(root, row, task, validate_build_target, _recorded_build_policy)

def checked_intent_policy(root, row, task, validate_target, policy_for):
    """Bind the target, class, source fingerprint and intent key to the original row."""
    kind = str(row["build_kind"] or "").strip().upper()
    validated_target = str(row["validated_target"] or "").strip()
    if kind not in BUILD_INTENT_KINDS:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:BUILD_KIND_NOT_ALLOWLISTED"
    if kind != "LAKE_PROJECT_CHECK" and task is None:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:TASK_REQUIRED"
    target_input = validated_target if kind != "LAKE_PROJECT_CHECK" else ""
    try:
        scoped = leaf_scope.task_context(task) if validate_target is main_build_target else {}
    except (ValueError, TypeError, KeyError) as exc:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:" + str(exc)
    valid, target_reason, canonical_target, _target_path = validate_target(root, kind, target_input, **scoped)
    if not valid or canonical_target != validated_target:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:TARGET_NOT_VALIDATED:" + target_reason
    if task is not None and not main_task_scope(root, task, validated_target, kind):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:TASK_SCOPE_FORBIDDEN"
    try:
        policy = policy_for(kind, canonical_target)
    except ValueError as exc:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:" + str(exc)
    command = list(policy["command"])
    if str(row["class"] or "").upper() != str(policy["resource_class"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:RESOURCE_CLASS_NOT_MAIN_POLICY"
    if str(row["resource_class"] or "").upper() != str(policy["resource_class"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:RESOURCE_CLASS_PROVENANCE_MISSING"
    if str(row["policy_version"] or "") != str(policy["policy_version"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:BUILD_POLICY_VERSION"
    if str(row["scheduling_policy"] or "") != str(policy["scheduling_policy"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:SCHEDULING_POLICY_MISMATCH"
    if int(row["exclusive"] or 0) != int(bool(policy["exclusive"])):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:EXCLUSIVE_POLICY_MISMATCH"
    if str(row["command_template_version"] or "") != BUILD_COMMAND_TEMPLATE_VERSION:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:COMMAND_TEMPLATE_VERSION"
    if parse_build_argv(row) != command:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:COMMAND_NOT_MAIN_CANONICAL"
    source_fp = str(row["source_fingerprint"] or "")
    if kind == recovery.RECOVERY_KIND and (str(row["provenance_status"] or "") != "MAIN_STRUCTURED_VALIDATED" or row["worker_id"] or row["lease_id"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:GENERATION_RECOVERY_MAIN_ONLY"
    if kind == tree.TREE_KIND and (str(row["provenance_status"] or "") != "MAIN_STRUCTURED_VALIDATED" or row["worker_id"] or row["lease_id"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:FRESH_TREE_MAIN_ONLY"
    if kind == FRESH_KIND and (str(row["provenance_status"] or "") != "MAIN_STRUCTURED_VALIDATED" or row["worker_id"] or row["lease_id"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:FRESH_ARTIFACT_MAIN_ONLY"
    if kind == REPLAY_KIND and (str(row["provenance_status"] or "") != "MAIN_STRUCTURED_VALIDATED" or row["worker_id"] or row["lease_id"]):
        return None, "BUILD_EXECUTION_POLICY_REFUSED:BASIS_REPLAY_MAIN_ONLY"
    if not source_fp or main_source_fingerprint(root, kind, canonical_target).lower() != source_fp.lower():
        return None, "BUILD_EXECUTION_POLICY_REFUSED:SOURCE_FINGERPRINT_STALE"
    expected_intent_key = canonical_build_intent_key(str(row["task_id"] or ""), kind, canonical_target, source_fp)
    if str(row["intent_key"] or "").lower() != expected_intent_key:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:INTENT_KEY_MISMATCH"
    resource_class = str(row["class"] or "").upper()
    trigger = str(row["trigger_type"] or "").strip().upper()
    checkpoint_ref = str(row["checkpoint_ref"] or "").strip()
    if resource_class == "B3":
        if trigger not in BUILD_TRIGGER_TYPES:
            return None, "BUILD_EXECUTION_POLICY_REFUSED:B3_TRIGGER_INVALID"
        if not checkpoint_ref:
            return None, "BUILD_EXECUTION_POLICY_REFUSED:B3_CHECKPOINT_REF_MISSING"
    elif trigger or checkpoint_ref:
        return None, "BUILD_EXECUTION_POLICY_REFUSED:BUILD_TRIGGER_ONLY_FOR_B3"
    return command, ""
