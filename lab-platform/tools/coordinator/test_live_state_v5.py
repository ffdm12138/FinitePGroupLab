#!/usr/bin/env python3
"""V5 live-state suite (C).

This wrapper is the only component that requires the checkout's live
``.coord/state.sqlite`` and current task ledger.  The closeout runner executes
it for the live root; synthetic targets mark it skipped so A+B can be replayed
without pretending that a copied audit package has live machine state.
"""

from __future__ import annotations

import inspect
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))

import test_launch_gate  # noqa: E402

SYNTHETIC_SKIP_REASON = "live-state suite is reserved for live closeout"


def live_test_cases() -> list[type[unittest.TestCase]]:
    """Return the launch-gate cases without star-import or namespace surgery."""
    return [
        value
        for value in vars(test_launch_gate).values()
        if inspect.isclass(value) and issubclass(value, unittest.TestCase)
    ]


def mark_synthetic_skip() -> None:
    for case in live_test_cases():
        unittest.skip(SYNTHETIC_SKIP_REASON)(case)


class LiveStateLaunchGateCase(test_launch_gate.StateAndEvidenceTests):
    """Expose TestCase to test runners that inspect module classes."""
    pass


if os.environ.get("COORD_V5_SYNTHETIC_INNER") == "1":
    mark_synthetic_skip()
    unittest.skip(SYNTHETIC_SKIP_REASON)(LiveStateLaunchGateCase)


if __name__ == "__main__":
    unittest.main(module=test_launch_gate, verbosity=2)
