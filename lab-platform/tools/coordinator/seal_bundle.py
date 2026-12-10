#!/usr/bin/env python3
"""Immutable architecture seal-bundle assembly and atomic promotion.

OWNED: the seal-bundle document set (source inventory, cleanup receipt,
       verified historical ledger inventory, frozen frontier snapshot,
       pre-seal test summary, readiness snapshot), same-disk staging,
       verification, and atomic promotion.
FORBIDDEN: readiness verdict computation, certificate writing, CLI wiring,
           any mutable runtime write.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import build_history
import check_legacy_code_hygiene

from core import (
    architecture_dir,
    atomic_write_bytes,
    canonical_repo_identity_v1,
    file_sha256,
    now_iso,
    read_json_object,
)
from projections import (
    SEAL_BUNDLE_MANIFEST_NAME,
    SEAL_BUNDLE_SCHEMA,
    SEAL_DIR_NAME,
    seal_bundle_root_digest,
    seal_bundle_read_dir,
)


SEAL_SOURCE_INVENTORY_NAME = "ARCHITECTURE_SOURCE_INVENTORY.json"
SEAL_CLEANUP_RECEIPT_NAME = "CLEANUP_RECEIPT.json"
SEAL_LEDGER_INVENTORY_NAME = "LEDGER_INVENTORY.json"
SEAL_FRONTIER_SNAPSHOT_NAME = "FRONTIER_SNAPSHOT.json"
SEAL_TEST_SUMMARY_NAME = "TEST_SUMMARY_AT_SEAL.json"
SEAL_READINESS_NAME = "READINESS_AT_SEAL.json"


def _file_entry(root: Path, path: Path) -> dict[str, Any]:
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": file_sha256(path),
        "size": path.stat().st_size,
    }


def build_payloads(
    root: Path,
    evidence_dir: Path,
    test_summary: dict[str, Any],
    evidence_payload: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Assemble every immutable seal-bundle document in memory."""
    root = Path(root).resolve()
    arch = architecture_dir(root)
    generated_at = now_iso()

    source_files = [
        _file_entry(root, path)
        for path in sorted((root / "tools" / "coordinator").glob("*.py"))
    ]
    source_files += [
        _file_entry(root, path)
        for path in sorted((root / "tools").glob("check_*.py"))
        + sorted((root / "tools").glob("verify_*.py"))
    ]
    source_files.sort(key=lambda entry: entry["path"])
    source_inventory = {
        "schema_version": "V5_SEAL_SOURCE_INVENTORY_V1",
        "generated_at": generated_at,
        "file_count": len(source_files),
        "files": source_files,
    }

    hygiene = check_legacy_code_hygiene.scan(root)
    if hygiene.get("result") != "PASS":
        raise RuntimeError("SEAL_CLEANUP_RECEIPT_HYGIENE_FAIL")
    legacy_scan_path = Path(evidence_dir) / "ACTIVE_LEGACY_REFERENCE_SCAN.json"
    legacy_scan = read_json_object(legacy_scan_path)
    if int(legacy_scan.get("active_legacy_reference_count", -1)) != 0:
        raise RuntimeError("SEAL_CLEANUP_RECEIPT_LEGACY_REFERENCES")
    cleanup_receipt = {
        "schema_version": "V5_SEAL_CLEANUP_RECEIPT_V1",
        "generated_at": generated_at,
        "legacy_code_hygiene": hygiene,
        "active_legacy_reference_scan": {
            "path": legacy_scan_path.relative_to(root).as_posix(),
            "sha256": file_sha256(legacy_scan_path),
            "active_legacy_reference_count": int(legacy_scan.get("active_legacy_reference_count", -1)),
            "result": str(legacy_scan.get("result") or ""),
        },
    }

    ledger_ok, ledger_receipt = build_history.verify_ledger(root)
    if not ledger_ok:
        raise RuntimeError(
            "SEAL_LEDGER_VERIFY_FAILED:" + ",".join(ledger_receipt.get("failures") or [])[:180]
        )
    ledger_dir = root / build_history.LEDGER_DIR_REL
    ledger_files = sorted(
        (_file_entry(root, path) for path in ledger_dir.iterdir() if path.is_file()),
        key=lambda entry: entry["path"],
    )
    ledger_inventory = {
        "schema_version": "V5_SEAL_LEDGER_INVENTORY_V1",
        "generated_at": generated_at,
        "ledger_dir": build_history.LEDGER_DIR_REL.as_posix(),
        "verify_ledger": "PASS",
        "file_count": len(ledger_files),
        "files": ledger_files,
    }

    plan = read_json_object(arch / "THAW_PLAN.json")
    reaudit_path = arch / "CANDIDATE_FRONTIER_REAUDIT.json"
    frontier_snapshot = {
        "schema_version": "V5_SEAL_FRONTIER_SNAPSHOT_V1",
        "generated_at": generated_at,
        "apply_allowed": plan.get("apply_allowed"),
        "candidate_frontier": plan.get("candidate_frontier"),
        "thaw_plan_sha256": file_sha256(arch / "THAW_PLAN.json"),
        "reaudit_sha256": file_sha256(reaudit_path) if reaudit_path.is_file() else "",
    }

    return {
        SEAL_SOURCE_INVENTORY_NAME: source_inventory,
        SEAL_CLEANUP_RECEIPT_NAME: cleanup_receipt,
        SEAL_LEDGER_INVENTORY_NAME: ledger_inventory,
        SEAL_FRONTIER_SNAPSHOT_NAME: frontier_snapshot,
        SEAL_TEST_SUMMARY_NAME: dict(test_summary),
        SEAL_READINESS_NAME: dict(evidence_payload),
    }


def stage_and_promote(
    root: Path, payloads: dict[str, dict[str, Any]]
) -> tuple[Path, dict[str, Any]]:
    """Write the bundle to same-disk staging, verify it, then promote atomically."""
    root = Path(root).resolve()
    materials = {
        name: (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        for name, payload in payloads.items()
    }
    entries = [
        {
            "path": name,
            "sha256": hashlib.sha256(material).hexdigest(),
            "size": len(material),
        }
        for name, material in sorted(materials.items())
    ]
    root_digest = seal_bundle_root_digest(entries)
    sealed_date = datetime.now(timezone.utc).strftime("%Y%m%d")
    seal_id = f"V5-SEAL-{sealed_date}-{root_digest[:12]}"
    manifest = {
        "schema_version": SEAL_BUNDLE_SCHEMA,
        "seal_id": seal_id,
        "generated_at": now_iso(),
        "canonical_root": canonical_repo_identity_v1(root)["canonical_root"],
        "file_count": len(entries),
        "files": entries,
        "root_sha256": root_digest,
    }
    manifest_material = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    seals_root = architecture_dir(root) / SEAL_DIR_NAME
    staging = seals_root / (".staging-" + seal_id + "-" + uuid.uuid4().hex)
    final = seals_root / seal_id
    if final.exists() or seal_bundle_read_dir(root, final.relative_to(root).as_posix()).exists():
        raise RuntimeError("SEAL_ID_COLLISION:" + seal_id)
    staging.mkdir(parents=True)
    try:
        for name, material in sorted(materials.items()):
            atomic_write_bytes(staging / name, material)
        atomic_write_bytes(staging / SEAL_BUNDLE_MANIFEST_NAME, manifest_material)
        for entry in entries:
            staged = staging / entry["path"]
            if not staged.is_file() or file_sha256(staged) != entry["sha256"]:
                raise RuntimeError("SEAL_STAGING_VERIFY_FAILED:" + entry["path"])
            if int(staged.stat().st_size) != int(entry["size"]):
                raise RuntimeError("SEAL_STAGING_SIZE_FAILED:" + entry["path"])
        manifest_sha = file_sha256(staging / SEAL_BUNDLE_MANIFEST_NAME)
        os.replace(str(staging), str(final))
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    binding = {
        "seal_id": seal_id,
        "dir": final.relative_to(root).as_posix(),
        "manifest_sha256": manifest_sha,
        "root_sha256": root_digest,
        "source_inventory_sha256": next(
            entry["sha256"] for entry in entries if entry["path"] == SEAL_SOURCE_INVENTORY_NAME
        ),
        "readiness_at_seal_sha256": next(
            entry["sha256"] for entry in entries if entry["path"] == SEAL_READINESS_NAME
        ),
    }
    return final, binding
