#!/usr/bin/env python3
"""Fail-closed verifier for the tracked Historical Build Ledger.

The ledger under ``docs/history/builds/`` is the canonical historical asset;
the SQLite tables are a derived read-only query index.  This gate re-derives
every ledger digest from the tracked files alone and refuses the seal when
any hash, count, digest, or invariance field drifts.  It never reads or
writes mutable runtime state.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent / "coordinator"))

from build_history import (  # noqa: E402
    BUILDS_LEDGER_NAME,
    EVENT_LEDGER_SCHEMA,
    HISTORICAL_RECORD_CLASS,
    INDEX_SCHEMA,
    LEDGER_DIR_REL,
    LEDGER_SCHEMA,
    MANIFEST_NAME,
    MANIFEST_SCHEMA,
    MISSING_SOURCE_EVIDENCE,
    _read_jsonl,
    verify_ledger,
)


SCHEMA = "BUILD_HISTORY_LEDGER_CHECK_V1"
SOURCE_EVIDENCE_FIELDS = ("stdout_provenance", "stderr_provenance", "output_sha256_provenance")


def scan(root: Path) -> dict[str, Any]:
    root = Path(root).resolve()
    failures: list[str] = []
    ok, receipt = verify_ledger(root)
    if not ok:
        failures.extend(receipt.get("failures") or ["LEDGER_VERIFY_FAILED"])
    manifest = receipt.get("manifest") if isinstance(receipt.get("manifest"), dict) else {}
    if manifest:
        expected_schema_fields = {
            "schema_version": MANIFEST_SCHEMA,
            "build_ledger_schema": LEDGER_SCHEMA,
            "event_ledger_schema": EVENT_LEDGER_SCHEMA,
            "sqlite_index_schema": INDEX_SCHEMA,
        }
        for key, expected in sorted(expected_schema_fields.items()):
            if str(manifest.get(key) or "") != expected:
                failures.append(f"MANIFEST_FIELD:{key}")
    invariants_ok = True
    record_count = 0
    directory = root / LEDGER_DIR_REL
    builds_path = directory / BUILDS_LEDGER_NAME
    if builds_path.is_file() and not any(item.startswith("BUILDS_") for item in failures):
        try:
            for record in _read_jsonl(builds_path):
                record_count += 1
                if record.get("RECORD_CLASS") != HISTORICAL_RECORD_CLASS:
                    invariants_ok = False
                if record.get("EXECUTABLE") is not False or record.get("CURRENT_EVIDENCE") is not False:
                    invariants_ok = False
                for field in SOURCE_EVIDENCE_FIELDS:
                    if str(record.get(field) or "") != MISSING_SOURCE_EVIDENCE:
                        invariants_ok = False
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            failures.append("BUILDS_LEDGER_REREAD")
    elif not failures:
        failures.append("BUILDS_MISSING")
    if not invariants_ok:
        failures.append("HISTORICAL_INVARIANCE_FIELDS")
    if record_count and manifest and record_count != int(manifest.get("build_count", -1)):
        failures.append("REREAD_BUILD_COUNT")
    failures = sorted(set(failures))
    return {
        "schema_version": SCHEMA,
        "ledger_dir": (LEDGER_DIR_REL).as_posix(),
        "manifest_present": (directory / MANIFEST_NAME).is_file(),
        "build_record_count": record_count,
        "verify_ledger_result": "PASS" if ok else "FAIL",
        "failures": failures,
        "result": "PASS" if not failures else "FAIL",
        "fail_closed": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="verify the tracked historical build ledger")
    parser.add_argument("--root", default=".")
    parser.add_argument("--json", dest="json_path", default="")
    args = parser.parse_args()
    payload = scan(Path(args.root))
    if args.json_path:
        path = Path(args.json_path)
        if not path.is_absolute():
            path = Path(args.root).resolve() / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("BUILD_HISTORY_LEDGER=" + payload["result"])
    print("VERIFY_LEDGER=" + payload["verify_ledger_result"])
    print("BUILD_RECORD_COUNT=" + str(payload["build_record_count"]))
    for failure in payload["failures"]:
        print("LEDGER_FAILURE=" + failure)
    return 0 if payload["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
