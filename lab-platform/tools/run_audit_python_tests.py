"""Automated audit regression test runner for finite p-groups trusted base."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TEST_SUITES = [
    "tools/test_audit_package_scope.py",
    "tools/test_basis_replay.py",
    "tools/test_basis_environment.py",
    "tools/coordinator/test_build_runner_persistent_logs.py",
    "tools/coordinator/test_history_schema_basis_replay.py",
    "tools/coordinator/test_lean_audit_unknown_roots.py",
]

def main():
    failed = []
    print("=== Running FinitePGroups Audit Regression Test Suite ===")
    for suite in TEST_SUITES:
        print(f"Running {suite}...")
        res = subprocess.run([sys.executable, str(ROOT / suite)], cwd=ROOT)
        if res.returncode != 0:
            failed.append((suite, res.returncode))

    print("\n=== Test Suite Summary ===")
    if failed:
        print(f"FAILED: {len(failed)} suites failed:")
        for suite, rc in failed:
            print(f"  - {suite} (rc={rc})")
        sys.exit(1)
    else:
        print(f"ALL PASS: {len(TEST_SUITES)} suites passed cleanly.")
        sys.exit(0)

if __name__ == "__main__":
    main()
