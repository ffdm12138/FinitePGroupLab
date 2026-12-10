"""Snapshot boundary regressions: pure strings, no runtime database or Lean."""
from __future__ import annotations
import sys
import unittest
from pathlib import Path

COORDINATOR = Path(__file__).resolve().parent / 'coordinator'
if str(COORDINATOR) not in sys.path:
    sys.path.insert(0, str(COORDINATOR))
import snapshot


class SnapshotProjectionBoundaryTests(unittest.TestCase):
    BLOCK = '<!-- GENERATED: registry status index -->\nregistry bytes\n<!-- /GENERATED: registry status index -->'

    def test_generated_tail_is_not_history(self) -> None:
        tail = '\n\n' + self.BLOCK + '\n'
        self.assertEqual(snapshot.ensure_history_prefix(tail), tail)

    def test_multiple_generated_blocks_are_not_history(self) -> None:
        tail = '\n' + self.BLOCK + '\n\n' + self.BLOCK.replace('registry status index', 'other projection') + '\n'
        self.assertEqual(snapshot.ensure_history_prefix(tail), tail)

    def test_actual_manual_history_is_preserved(self) -> None:
        tail = '\nmanual evidence\n' + self.BLOCK + '\n'
        actual = snapshot.ensure_history_prefix(tail)
        self.assertIn(snapshot.HISTORY_BEGIN, actual)
        self.assertIn('manual evidence', actual)
        self.assertIn(self.BLOCK, actual)

    def test_malformed_generated_tail_is_not_discarded(self) -> None:
        tail = '\n<!-- GENERATED: unmatched -->\nretained evidence\n'
        actual = snapshot.ensure_history_prefix(tail)
        self.assertIn('retained evidence', actual)
        self.assertIn(snapshot.HISTORY_BEGIN, actual)

    def test_empty_tail_is_unchanged(self) -> None:
        self.assertEqual(snapshot.ensure_history_prefix('\n\n'), '\n\n')

    def test_splice_preserves_projection_only_framing(self) -> None:
        text = '# STATUS\n\n' + snapshot.STATUS_BEGIN + '\nold\n' + snapshot.STATUS_END + '\n\n' + self.BLOCK + '\n'
        actual = snapshot.splice_status(text, 'new runtime')
        self.assertNotIn(snapshot.HISTORY_BEGIN, actual)
        self.assertIn(self.BLOCK, actual)
        self.assertEqual(snapshot.splice_status(actual, 'new runtime'), actual)


if __name__ == '__main__':
    unittest.main()
