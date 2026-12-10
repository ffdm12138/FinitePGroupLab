"""Read-only boundary contracts using private files and an in-memory task table."""
from __future__ import annotations
import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import frontier_authority as authority
import research_continuity as continuity
import research_paths as paths
import stop_gate_control as control
import stop_gate_state as state
import task_admission_identity as identity
import tasks
import transactions


class FrontierReadBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='frontier-read-contract-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_research_path_retains_canonical_literal_and_root_escape_rejection(self):
        self.assertIs(continuity.ContinuityError, paths.ContinuityError)
        self.assertIs(continuity._path, paths._path)
        self.assertEqual(paths._path(self.root, 'work/report.md'), self.root / 'work/report.md')
        for bad in (None, '', '/absolute', '../escape', 'work/../escape', 'work\\file', 'C:relative',
                    'work//file', './work/file', 'work/file/'):
            with self.subTest(path=bad), self.assertRaises(paths.ContinuityError):
                paths._path(self.root, bad)
        outside = tempfile.TemporaryDirectory(prefix='frontier-outside-')
        self.addCleanup(outside.cleanup)
        link = self.root / 'escape-link'
        try:
            link.symlink_to(Path(outside.name), target_is_directory=True)
        except OSError:
            # Windows may not grant symlink creation; the literal guards above
            # still execute. Native junction checks live in planning path tests.
            return
        with self.assertRaisesRegex(paths.ContinuityError, 'PATH_ESCAPES_ROOT'):
            paths._path(self.root, 'escape-link/private.md')

    def test_declared_scope_preserves_exact_descendant_and_json_list_semantics(self):
        self.assertIs(continuity._covered, paths._covered)
        for scopes in (['work/leaf/**'], '["work/leaf/**"]', ['work\\leaf\\']):
            with self.subTest(scopes=scopes):
                self.assertTrue(paths._covered('work/leaf', scopes))
                self.assertTrue(paths._covered('work/leaf/proof.md', scopes))
                self.assertFalse(paths._covered('work/leaf-other/proof.md', scopes))
                self.assertFalse(paths._covered('article/proof.md', scopes))
        self.assertFalse(paths._covered('work/leaf/proof.md', []))

    def test_stop_reader_preserves_precedence_corrupt_pending_and_all_files(self):
        self.assertIs(control.StopGateError, state.StopGateError)
        self.assertIs(control.stop_override, state.stop_override)
        (self.root / '.coord').mkdir()
        marker = self.root / state.MARKER
        pending = self.root / state.PENDING
        marker.write_bytes(b'explicit operator stop\n')
        pending.write_bytes(b'{corrupt')
        before = {p: p.read_bytes() for p in (marker, pending)}
        with patch.dict(os.environ, {key: '' for key in state.ENV_FLAGS}):
            self.assertEqual(state.stop_override(self.root), 'pending stop-gate operator transaction')
            self.assertEqual(state.pending_stop_gate(self.root), 'CORRUPT_STOP_GATE_PENDING')
            self.assertEqual(state.stop_override(self.root, include_pending=False), state.MARKER)
            with patch.dict(os.environ, {state.ENV_FLAGS[0]: 'true'}):
                self.assertEqual(state.stop_override(self.root), 'environment:' + state.ENV_FLAGS[0])
                (self.root / 'campaign').mkdir()
                (self.root / 'campaign/STOP').write_text('stop')
                self.assertEqual(state.stop_override(self.root), 'campaign/STOP')
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        pending.write_text(json.dumps({'schema': state.SCHEMA, 'transaction_id': 'STOP-GATE-test'}))
        self.assertEqual(state.pending_stop_gate(self.root), 'STOP-GATE-test')
        pending.write_text(json.dumps({'schema': state.SCHEMA, 'transaction_id': '../bad'}))
        self.assertEqual(state.pending_stop_gate(self.root), 'CORRUPT_STOP_GATE_PENDING')

    def test_original_applying_hash_and_sqlite_commit_key_are_shared_exactly(self):
        record = {'transaction_id': 'TX-原始-01', 'actor': 'main', 'task_id': 'TASK-1', 'state': 'APPLYING',
            'operations': [{'op': 'CREATE_FOLLOWUP_TASK', 'record': {'task_id': 'TASK-1', 'target': '群论样例'}}],
            'files_changed': [], 'operations_applied': [], 'updated_at': 'first', 'record_sha256': 'old'}
        expected = '44987a41aa4e3334b1ca619079b4336a78b600d4faefa72d82b33b5490bcaeec'
        self.assertIs(transactions._applying_record_hash, identity._applying_record_hash)
        self.assertIs(transactions._commit_decision_key, identity._commit_decision_key)
        self.assertEqual(identity._applying_record_hash(record), expected)
        self.assertEqual(identity._applying_record_hash({**record, 'updated_at': 'next', 'record_sha256': 'new'}), expected)
        changed = copy.deepcopy(record)
        changed['operations'][0]['record']['target'] = 'stronger claim'
        self.assertNotEqual(identity._applying_record_hash(changed), expected)
        self.assertEqual(identity._commit_decision_key('TX-原始-01'), 'transaction_commit_receipt_v1:TX-原始-01')

    def test_task_contract_has_exact_runtime_exemptions_and_deep_copies_unknown_fields(self):
        self.assertIs(authority.task_contract, identity.task_contract)
        self.assertIs(authority.RUNTIME_FIELDS, identity.RUNTIME_FIELDS)
        self.assertEqual(identity.RUNTIME_FIELDS, frozenset({
            'state', 'blocker', 'owner_run_id', 'owner_role', 'claimed_at', 'heartbeat',
            'heartbeat_at', 'updated_at', 'last_seen_at', 'created_at'}))
        raw = {'task_id': 'TASK-1', 'owner_role': 'CHILD_WORKER', 'state': 'RUNNING',
               'new_contract_extension': {'exact_order': [2, 'noninner']},
               'source_bindings': [{'path': 'FinitePGroups/Example.lean', 'sha256': 'a' * 64}]}
        frozen = identity.task_contract(raw)
        self.assertEqual(set(frozen), {'task_id', 'new_contract_extension', 'source_bindings'})
        raw['new_contract_extension']['exact_order'].append('changed')
        raw['source_bindings'][0]['sha256'] = 'b' * 64
        self.assertEqual(frozen['new_contract_extension']['exact_order'], [2, 'noninner'])
        self.assertEqual(frozen['source_bindings'][0]['sha256'], 'a' * 64)
        self.assertNotEqual(identity.task_contract(raw), frozen)

    def test_lower_readers_load_without_main_controllers_or_mathematical_workflows(self):
        source = Path(__file__).resolve().parent
        script = '''import sys
sys.path.insert(0, sys.argv[1])
import frontier_admission_io, stop_gate_state, research_paths
for name in ('tasks', 'transactions', 'frontier_authority', 'frontier_continuation',
             'stop_gate_control', 'research_continuity', 'p02_formal_gate_r1212', 'builds', 'build_runner'):
    assert name not in sys.modules, name
'''
        completed = subprocess.run([sys.executable, '-B', '-c', script, str(source)],
                                   capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_formal_priority_still_requires_real_ready_selection_after_contract_gates(self):
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        self.addCleanup(conn.close)
        conn.execute('CREATE TABLE tasks(task_id,state)')
        prefix = 'TASK-FRONTIER-20261128-R122-P02-R128-LEAN-LEAF-'
        for name, status in (('GOOD', 'READY'), ('BLOCKED', 'BLOCKED'), ('WRONG', 'READY')):
            conn.execute('INSERT INTO tasks VALUES(?,?)', (prefix + name, status))
        row = dict(task_id='TASK-FRONTIER-20261128-R122-P02-R128-RESEARCH-CHECK',
                   jsonl_raw=json.dumps({'formal_link': {'fixture': True}}))
        seen = []
        def preflight(_conn, candidate, _root):
            seen.append(candidate['task_id'])
            return SimpleNamespace(ok=candidate['task_id'] == prefix + 'GOOD')
        with patch.object(tasks.p02_formal, 'contract') as contract, \
             patch.object(tasks.p02_formal, 'continuation') as continuation, \
             patch.object(tasks, 'claim_preflight', side_effect=preflight):
            self.assertEqual(tasks.formal_link_selection_error(self.root, conn, row),
                             'R1212_ACTIONABLE_FORMAL_LEAF:' + prefix + 'GOOD')
            contract.assert_called_once()
            continuation.assert_called_once()
            self.assertEqual(seen, [prefix + 'WRONG', prefix + 'GOOD'])
            contract.side_effect = ValueError('CHANGED_FORMAL_CONTRACT')
            seen.clear()
            self.assertEqual(tasks.formal_link_selection_error(self.root, conn, row), 'CHANGED_FORMAL_CONTRACT')
            self.assertEqual(seen, [])


if __name__ == '__main__':
    unittest.main()
