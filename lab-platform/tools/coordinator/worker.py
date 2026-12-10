#!/usr/bin/env python3
"""Worker message-plane entrypoint.

The implementation is deliberately isolated in :mod:`worker_protocol`.
Worker startup never imports the Main ``coord.py`` facade; process isolation is
the explicit harness/OS assumption recorded by the V5 receipts.
"""

from __future__ import annotations

from worker_protocol import build_parser, main


if __name__ == "__main__":
    raise SystemExit(main())
