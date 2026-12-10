#!/usr/bin/env python3
"""Pure V5 readiness receipt consumer.

This module performs no subprocesses, writes, projection refreshes, issue
resolution, or release transitions.  The closeout module owns receipt
generation; release and other consumers call this module only to validate the
already sealed artifacts.
"""

from __future__ import annotations

from core import (
    AUTHORITY_MODEL_V5,
    Any,
    CANONICAL_LAUNCH_MANIFEST_REL,
    CANONICAL_LAUNCH_MANIFEST_SCHEMA,
    CANONICAL_LAUNCH_READINESS_REL,
    CANONICAL_LAUNCH_READINESS_SCHEMA,
    ControlPlaneError,
    Path,
    V5_TEST_SUMMARY_REL,
    architecture_dir,
    file_sha256,
    hashlib,
    json,
    set_sha256,
)

FROZEN_V5_EVIDENCE_REL = Path("docs/history/v5/V5_DECOUPLING_EVIDENCE")
FROZEN_V5_EVIDENCE_MANIFEST_SHA256 = "05c581d7cf4c8cd150349e2e2d075493e3c3673e85ea99830633b95f44125a9e"
V5_EVIDENCE_SOURCE_NAMES = {
    "docs/architecture/AUTHORITY_MODEL.md": "AUTHORITY_MODEL.md",
    "docs/architecture/LAUNCH_CONTROL_MANIFEST.json": "LAUNCH_CONTROL_MANIFEST.json",
    "docs/NEXT_MATH_GOAL_DRAFT.md": "NEXT_MATH_GOAL_DRAFT.md",
    "docs/architecture/THUNDER_LAUNCH_READINESS_REPORT.json": "THUNDER_LAUNCH_READINESS_REPORT.json",
    "docs/architecture/WORKER_API_SURFACE.json": "WORKER_API_SURFACE.json",
}


def resolve_v5_evidence_path(root: Path, relative: Path | str, *, frozen: bool = False) -> Path:
    """Resolve one V5 read; writers retain their original live destinations."""
    root, logical = Path(root), Path(relative).as_posix()
    live = root / logical
    prefix = "docs/architecture/V5_DECOUPLING_EVIDENCE"
    source = V5_EVIDENCE_SOURCE_NAMES.get(logical)
    if source is None and logical != prefix and not logical.startswith(prefix + "/"):
        return live
    if source is not None and live.is_file() and not frozen:
        return live
    member = source if source is not None else logical[len(prefix):].lstrip("/")
    if member and ("/" in member or "\\" in member or ".." in member):
        raise ControlPlaneError("V5_EVIDENCE_MEMBER_PATH")
    current = root / prefix
    cold = root / FROZEN_V5_EVIDENCE_REL
    use_cold = frozen or source is not None or not current.exists()
    directory = cold if use_cold else current
    if not directory.exists():
        return directory / member
    manifest_path = directory / "EVIDENCE_MANIFEST.json"
    try:
        manifest_raw = manifest_path.read_bytes()
        manifest = json.loads(manifest_raw)
        entries = manifest["files"]
        if (not isinstance(entries, list) or not entries
                or manifest.get("schema_version") != "V5_DECOUPLING_EVIDENCE_MANIFEST_V1"
                or manifest.get("file_count") != len(entries)):
            raise ValueError("manifest")
        if use_cold and hashlib.sha256(manifest_raw).hexdigest() != FROZEN_V5_EVIDENCE_MANIFEST_SHA256:
            raise ValueError("frozen_manifest")
        names = set()
        for entry in entries:
            name = entry["path"]
            if (not isinstance(name, str) or not name or name in names
                    or "/" in name or "\\" in name or ".." in name):
                raise ValueError("member_path")
            names.add(name)
            raw = (directory / name).read_bytes()
            if len(raw) != entry["size"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                raise ValueError("member_bytes")
        unsigned = {"schema_version": manifest["schema_version"],
                    "file_count": manifest["file_count"], "files": entries, "root_sha256": ""}
        material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(("V5_DECOUPLING_EVIDENCE_V1|" + material).encode("utf-8")).hexdigest()
        detached = (directory / "manifest.sha256").read_text(encoding="utf-8").split()
        if digest != manifest.get("root_sha256") or not detached or detached[0] != digest:
            raise ValueError("bundle_digest")
        if member and member not in names | {"EVIDENCE_MANIFEST.json", "manifest.sha256"}:
            raise ValueError("member_not_declared")
    except (OSError, UnicodeError, ValueError, TypeError, KeyError) as exc:
        raise ControlPlaneError("V5_EVIDENCE_FROZEN_INVALID" if use_cold
                                else "V5_EVIDENCE_CURRENT_INCOMPLETE") from exc
    return directory / member

TEST_SUMMARY_SCHEMA = "TEST_SUMMARY_V5"


def _read_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _manifest_digest(root: Path, payload: dict[str, Any]) -> str:
    unsigned = dict(payload)
    unsigned["manifest_sha256"] = ""
    material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(
        ("LAUNCH_CONTROL_MANIFEST_V5|" + str(Path(root).resolve()) + "|" + material).encode("utf-8")
    ).hexdigest()


def _summary_digest(root: Path, payload: dict[str, Any]) -> str:
    unsigned = dict(payload)
    unsigned["summary_sha256"] = ""
    material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(
        ("TEST_SUMMARY_V5|" + str(Path(root).resolve()) + "|" + material).encode("utf-8")
    ).hexdigest()


def _ids(value: Any) -> list[str]:
    return [str(item).strip() for item in (value or []) if str(item).strip()]


def frozen_frontier_receipt(root: Path) -> tuple[dict[str, bool], dict[str, Any]]:
    """Verify the frozen candidate frontier against both seal baselines.

    Pure verification: it reads the thaw plan, the semantic re-audit receipt and
    the two frozen id sets, and never recomputes mathematical state.  The
    semantic-audit pool is a larger population than the frontier and never pays
    for a frontier gate; it is checked only as a coverage invariant.
    """
    root = Path(root).resolve()
    arch = architecture_dir(root)
    plan = _read_object(arch / "THAW_PLAN.json")
    reaudit = _read_object(arch / "CANDIDATE_FRONTIER_REAUDIT.json")
    repair = _read_object(arch / "DECOUPLING_BASELINE.json")
    seal = _read_object(arch / "V5_FINAL_SEAL_BASELINE.json")
    frontier = plan.get("candidate_frontier") if isinstance(plan.get("candidate_frontier"), dict) else {}
    plan_ids = _ids(frontier.get("task_ids"))
    repair_ids = _ids((repair.get("initial_machine_state_receipt") or {}).get("final_candidate_ids"))
    seal_ids = _ids((seal.get("frontier") or {}).get("candidate_ids"))
    pool = reaudit.get("semantic_audit_pool") if isinstance(reaudit.get("semantic_audit_pool"), dict) else {}
    pool_count = int(pool.get("count", -1))
    audited = {str(row.get("task_id")) for row in (reaudit.get("cards") or []) if isinstance(row, dict)}
    plan_set = set(plan_ids)
    # An empty frontier is a legal terminal contract: all frozen candidates
    # closed.  Baselines participate even when empty, as long as plan, repair,
    # seal, and re-audit agree on the same (possibly empty) id set.
    checks = {
        "candidate_frontier_frozen_exact": (
            repair.get("initial_machine_state_receipt") is not None
            and len(plan_set) == len(plan_ids) == len(set(repair_ids))
            and plan_set == set(repair_ids)
        ),
        "candidate_frontier_matches_seal_baseline": (
            isinstance(seal.get("frontier"), dict)
            and plan_set == set(seal_ids)
            and len(plan_ids) == len(seal_ids)
        ),
        "candidate_frontier_reaudit_agrees_with_plan": (
            set(_ids(reaudit.get("final_candidate_ids"))) == plan_set
            and len(_ids(reaudit.get("final_candidate_ids"))) == len(plan_ids)
        ),
        "semantic_audit_pool_covers_frontier": (
            pool_count >= len(plan_ids)
            and plan_set <= audited
            and bool((reaudit.get("candidate_summary_invariants") or {}).get("semantic_audit_pool_covers_frontier"))
        ),
        "candidate_frontier_reeaudited_without_problems": (
            reaudit.get("schema_version") == "CANDIDATE_SEMANTIC_REAUDIT_V1" and not reaudit.get("problems")
        ),
        "thaw_plan_frozen_and_plan_only": (
            plan.get("schema_version") == "THAW_PLAN_V3"
            and plan.get("source_state") == "FROZEN_BY_ARCH_REPAIR"
            and plan.get("apply_allowed") is False
            and plan.get("no_task_state_changes") is True
        ),
        "thaw_not_applied": not (arch / "THAW_APPLIED.json").is_file(),
        "release_not_applied": not (arch / "THUNDER_RELEASE_APPLIED.json").is_file(),
    }
    evidence = {
        "candidate_frontier_count": len(plan_ids),
        "repair_baseline_frontier_count": len(repair_ids),
        "seal_baseline_frontier_count": len(seal_ids),
        "semantic_audit_pool_count": pool_count,
        "candidate_frontier_set_sha256": set_sha256(plan_ids),
    }
    return checks, evidence


EVIDENCE_DIR_NAME = "V5_DECOUPLING_EVIDENCE"
EVIDENCE_MANIFEST_SCHEMA = "V5_DECOUPLING_EVIDENCE_MANIFEST_V1"


def portable_evidence_receipt(root: Path, *, frozen: bool = False) -> tuple[bool, list[str]]:
    """Recompute the evidence bundle from relative paths only.

    Portable audit evidence must stay verifiable after the bundle is copied to
    another directory, which is the property the live release receipt
    deliberately does *not* have.
    """
    dest = resolve_v5_evidence_path(Path(root).resolve(),
                                    "docs/architecture/" + EVIDENCE_DIR_NAME, frozen=frozen)
    payload = _read_object(dest / "EVIDENCE_MANIFEST.json")
    failures: list[str] = []
    files = payload.get("files")
    if payload.get("schema_version") != EVIDENCE_MANIFEST_SCHEMA or not isinstance(files, list) or not files:
        return False, ["evidence_manifest_invalid"]
    for entry in files:
        if not isinstance(entry, dict):
            failures.append("entry_not_object")
            continue
        name = str(entry.get("path") or "")
        if "/" in name or ".." in name or "\\" in name:
            failures.append("entry_path_not_relative:" + name)
            continue
        path = dest / name
        if not path.is_file():
            failures.append("missing:" + name)
        elif file_sha256(path) != str(entry.get("sha256") or ""):
            failures.append("hash_mismatch:" + name)
        elif int(path.stat().st_size) != int(entry.get("size", -1)):
            failures.append("size_mismatch:" + name)
    unsigned = {
        "schema_version": payload["schema_version"],
        "file_count": payload.get("file_count"),
        "files": files,
        "root_sha256": "",
    }
    material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(("V5_DECOUPLING_EVIDENCE_V1|" + material).encode("utf-8")).hexdigest()
    if digest != str(payload.get("root_sha256") or ""):
        failures.append("bundle_digest_mismatch")
    detached = dest / "manifest.sha256"
    if not detached.is_file() or detached.read_text(encoding="utf-8").split()[0] != digest:
        failures.append("detached_hash_mismatch")
    return not failures, failures


def release_receipt_is_root_bound(root: Path) -> bool:
    """Return True when the launch manifest digest varies with the repo root.

    This asserts only the binding *property*.  Whether the recorded digest is
    valid for *this* root is a post-seal fact enforced by
    ``validate_v5_readiness``; asserting it here would make a freshly copied,
    not-yet-sealed target unable to seal at all.
    """
    manifest = _read_object(resolve_v5_evidence_path(Path(root).resolve(), CANONICAL_LAUNCH_MANIFEST_REL))
    if not manifest.get("manifest_sha256"):
        return False
    here = _manifest_digest(Path(root).resolve(), manifest)
    elsewhere = _manifest_digest(Path(root).resolve().parent / "v5-other-checkout", manifest)
    return bool(here) and here != elsewhere


def sealed_gate_contract(root: Path) -> tuple[bool, list[str]]:
    """Compare the freshly sealed gate set against the frozen seal baseline.

    Gates may never disappear during a refactor, and a new gate must be
    registered in the baseline before it can be sealed.  Only the just-sealed
    report can satisfy this, so it is a post-seal condition.
    """
    root = Path(root).resolve()
    arch = architecture_dir(root)
    baseline = _read_object(arch / "V5_FINAL_SEAL_BASELINE.json")
    snapshot = baseline.get("readiness_snapshot") or {}
    report = _read_object(resolve_v5_evidence_path(root, CANONICAL_LAUNCH_READINESS_REL))
    checks = report.get("checks") if isinstance(report.get("checks"), dict) else {}
    sealed = set(checks)
    frozen = set(snapshot.get("check_keys") or [])
    added = set(snapshot.get("seal_round_added_check_keys") or [])
    failures: list[str] = []
    if not frozen or not snapshot:
        return False, ["seal_baseline_gate_ledger_absent"]
    if frozen - sealed:
        failures.append("removed_gate:" + ",".join(sorted(frozen - sealed))[:180])
    if sealed - frozen != added:
        failures.append("unregistered_gate:" + ",".join(sorted((sealed - frozen) ^ added))[:180])
    if len(sealed) != int(snapshot.get("expected_sealed_check_count", -1)):
        failures.append("gate_count_mismatch")
    if not checks or not all(bool(value) for value in checks.values()):
        failures.append("gate_not_all_true")
    return not failures, failures


def validate_v5_readiness(root: Path) -> dict[str, Any]:
    """Return the sealed V5 report or fail closed on any missing binding."""
    root = Path(root).resolve()
    report_path = resolve_v5_evidence_path(root, CANONICAL_LAUNCH_READINESS_REL)
    report = _read_object(report_path)
    if report.get("schema_version") != CANONICAL_LAUNCH_READINESS_SCHEMA:
        raise ControlPlaneError("V5_READINESS_SCHEMA_REQUIRED")
    if report.get("launch_gate_schema") != CANONICAL_LAUNCH_READINESS_SCHEMA:
        raise ControlPlaneError("V5_READINESS_GATE_SCHEMA_MISMATCH")
    if report.get("thunder_launch_readiness") != "PASS":
        raise ControlPlaneError("V5_READINESS_NOT_PASS")
    if report.get("authority_model") != AUTHORITY_MODEL_V5:
        raise ControlPlaneError("V5_READINESS_AUTHORITY_MODEL_INVALID")
    if report.get("bootstrap_secret_required") is not False:
        raise ControlPlaneError("V5_READINESS_BOOTSTRAP_FORBIDDEN")
    if report.get("main_" + "capability_required") is not False:
        raise ControlPlaneError("V5_READINESS_CAPABILITY_FORBIDDEN")
    if report.get("release_or_thaw_apply_performed") is not False:
        raise ControlPlaneError("V5_READINESS_APPLY_MARKER_INVALID")
    checks = report.get("checks")
    if not isinstance(checks, dict) or not checks or not all(bool(value) for value in checks.values()):
        raise ControlPlaneError("V5_READINESS_CHECKS_NOT_PASS")
    if report.get("full_v5_fast_suite") is not True:
        raise ControlPlaneError("V5_READINESS_FULL_SUITE_REQUIRED")
    count = int(report.get("full_v5_fast_test_count", 0) or 0)
    minimum = int(report.get("full_v5_fast_test_minimum", 40) or 40)
    if count < minimum or count < 40:
        raise ControlPlaneError("V5_READINESS_TEST_COUNT_TOO_LOW")

    manifest_path = resolve_v5_evidence_path(root, CANONICAL_LAUNCH_MANIFEST_REL)
    manifest = _read_object(manifest_path)
    if manifest.get("schema_version") != CANONICAL_LAUNCH_MANIFEST_SCHEMA:
        raise ControlPlaneError("V5_LAUNCH_MANIFEST_SCHEMA_REQUIRED")
    if manifest.get("authority_model") != AUTHORITY_MODEL_V5:
        raise ControlPlaneError("V5_LAUNCH_MANIFEST_AUTHORITY_MODEL_INVALID")
    if manifest.get("bootstrap_secret_required") is not False or manifest.get("main_" + "capability_required") is not False:
        raise ControlPlaneError("V5_LAUNCH_MANIFEST_LEGACY_AUTHORITY")
    if manifest.get("token_rotation_or_expiry_gate") is not False:
        raise ControlPlaneError("V5_LAUNCH_MANIFEST_ROTATION_GATE")
    if manifest.get("missing_files"):
        raise ControlPlaneError("V5_LAUNCH_MANIFEST_MISSING_FILES")
    manifest_hash = str(manifest.get("manifest_sha256") or "")
    if not manifest_hash or manifest_hash != _manifest_digest(root, manifest):
        raise ControlPlaneError("V5_LAUNCH_MANIFEST_DIGEST_MISMATCH")
    if str(report.get("launch_control_manifest_schema") or "") != CANONICAL_LAUNCH_MANIFEST_SCHEMA:
        raise ControlPlaneError("V5_READINESS_MANIFEST_SCHEMA_REQUIRED")
    if str(report.get("launch_control_manifest_sha256") or "") != manifest_hash:
        raise ControlPlaneError("V5_READINESS_MANIFEST_HASH_MISMATCH")

    summary_path = resolve_v5_evidence_path(root, V5_TEST_SUMMARY_REL)
    summary = _read_object(summary_path)
    if summary.get("schema_version") != TEST_SUMMARY_SCHEMA:
        raise ControlPlaneError("V5_TEST_SUMMARY_SCHEMA_REQUIRED")
    if summary.get("status") != "PASS" or summary.get("full_v5_fast_suite") is not True:
        raise ControlPlaneError("V5_TEST_SUMMARY_NOT_PASS")
    if summary.get("full_suite_executed") is not True:
        raise ControlPlaneError("V5_TEST_SUMMARY_FULL_SUITE_REQUIRED")
    summary_count = int(summary.get("test_count", 0) or 0)
    if summary_count < 40 or summary_count < int(summary.get("expected_test_count_min", 40) or 40):
        raise ControlPlaneError("V5_TEST_SUMMARY_COUNT_TOO_LOW")
    if int(summary.get("failed", -1)) != 0 or int(summary.get("errors", -1)) != 0:
        raise ControlPlaneError("V5_TEST_SUMMARY_FAILURES_PRESENT")
    if int(summary.get("returncode", 1)) != 0:
        raise ControlPlaneError("V5_TEST_SUMMARY_RETURN_CODE_FAILED")
    components = summary.get("component_suites")
    if not isinstance(components, dict):
        raise ControlPlaneError("V5_TEST_SUMMARY_COMPONENTS_REQUIRED")
    for label in ("unit", "synthetic", "live"):
        component = components.get(label)
        if not isinstance(component, dict):
            raise ControlPlaneError("V5_TEST_SUMMARY_COMPONENT_MISSING:" + label)
        if int(component.get("returncode", 1)) != 0:
            raise ControlPlaneError("V5_TEST_SUMMARY_COMPONENT_FAILED:" + label)
        if int(component.get("test_count", 0) or 0) <= 0:
            raise ControlPlaneError("V5_TEST_SUMMARY_COMPONENT_EMPTY:" + label)
        if int(component.get("failed", -1)) != 0 or int(component.get("errors", -1)) != 0:
            raise ControlPlaneError("V5_TEST_SUMMARY_COMPONENT_FAILURES:" + label)
    if str(summary.get("manifest_sha256") or "") != manifest_hash:
        raise ControlPlaneError("V5_TEST_SUMMARY_MANIFEST_HASH_MISMATCH")
    summary_hash = str(summary.get("summary_sha256") or "")
    if not summary_hash or summary_hash != _summary_digest(root, summary):
        raise ControlPlaneError("V5_TEST_SUMMARY_DIGEST_MISMATCH")
    report_summary_hash = str(report.get("test_summary_sha256") or "")
    if not report_summary_hash or report_summary_hash != file_sha256(summary_path):
        raise ControlPlaneError("V5_READINESS_TEST_SUMMARY_HASH_MISMATCH")
    if report.get("full_v5_fast_test_count") != summary_count:
        raise ControlPlaneError("V5_READINESS_TEST_COUNT_BINDING_MISMATCH")
    return report


def require_canonical_v5_readiness(root: Path) -> dict[str, Any]:
    """Compatibility name used by Main release consumers."""
    return validate_v5_readiness(root)


def run_canonical_launch_readiness_v5(
    root: Path,
    db: Path | None = None,
    jsonl: Path | None = None,
    *,
    full_suite: bool = True,
    resolve_impact_issues: bool = False,
) -> dict[str, Any]:
    """Read the sealed receipt; generation is owned by ``closeout.py``."""
    if not full_suite:
        raise ControlPlaneError("V5_READINESS_CONSUMER_REQUIRES_SEALED_FULL_SUITE")
    return validate_v5_readiness(Path(root))
