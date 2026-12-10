#!/usr/bin/env python3
"""Independent post-seal verifier for the V5 architecture certificate.

Read-only everywhere.  Re-derives the seal-bundle hashes, the canonical
repository identity, and the git implementation binding from the checkout
itself; never consumes the certificate's own presence as evidence.  A later
mutable readiness refresh does not invalidate the certificate verified here.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent / "coordinator"))

from projections import verify_architecture_seal  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="verify the sealed V5 architecture certificate")
    parser.add_argument("--root", default=".")
    parser.add_argument("--json", dest="json_path", default="")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    ok, failures = verify_architecture_seal(root)
    payload = {
        "schema_version": "V5_ARCHITECTURE_SEAL_VERIFICATION_V1",
        "root": str(root),
        "result": "PASS" if ok else "FAIL",
        "failures": failures,
        "fail_closed": True,
    }
    if args.json_path:
        path = Path(args.json_path)
        if not path.is_absolute():
            path = root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("V5_ARCHITECTURE_SEAL_VERIFICATION=" + payload["result"])
    for failure in failures:
        print("SEAL_VERIFICATION_FAILURE=" + failure)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
