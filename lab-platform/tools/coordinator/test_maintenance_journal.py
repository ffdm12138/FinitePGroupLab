"""Focused journal boundary tests with only private tiny fixtures and no processes."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import tomllib
import unittest

_BEFORE_SERVICE_IMPORT = set(sys.modules)
import maintenance_journal as journal
_SERVICE_IMPORTS = set(sys.modules) - _BEFORE_SERVICE_IMPORT


CONFIG = (b'[scheduler]\nNEW_THEOREM_EXPLORATION=false # keep comment\n'
          b'NEW_RESEARCH_FRONTIER_ADVANCE=false\n[lake]\nLAKE_MAX_CAPACITY=1\n')


class JournalBoundary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.request = {'schema': journal.REQUEST_SCHEMA, 'reason': 'fixture contract',
                        'expected_policy_sha256': journal._digest(CONFIG),
                        'updates': {'NEW_THEOREM_EXPLORATION': True},
                        'expected_values': {'NEW_THEOREM_EXPLORATION': False}}

    def record(self):
        after = journal._replacement(CONFIG, self.request)
        return {'schema': journal.SCHEMA, 'transaction_id': 'POLICY-TEST',
                'request': copy.deepcopy(self.request), 'owner_binding': {'fixture': True},
                'before_base64': base64.b64encode(CONFIG).decode(),
                'before_sha256': journal._digest(CONFIG), 'after_sha256': journal._digest(after),
                'projection_snapshots': {'docs/EFFECTIVE_POLICY.md': None}}

    def write_record(self, record, *, reseal=True):
        if reseal:
            record['binding_sha256'] = journal._json_digest({key: record[key] for key in (
                'request', 'owner_binding', 'before_base64', 'before_sha256', 'after_sha256',
                'projection_snapshots')})
        path = journal._journal_path(self.root, 'POLICY-TEST')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding='utf8')
        return path

    def test_journal_and_path_escape_fail_closed(self):
        with self.assertRaises(journal.PolicyUpdateError):
            journal._path(self.root, '../outside')
        with self.assertRaises(journal.PolicyUpdateError):
            journal._journal_path(self.root, 'POLICY-../outside')

    def test_scope_comparison_requires_path_boundary(self):
        self.assertTrue(journal._covers(['docs/research/'], 'docs/research/a.md'))
        self.assertFalse(journal._covers(['docs/research'], 'docs/research_extra/a.md'))
        self.assertFalse(journal._covers(['.', '/', ''], 'anything'))

    def test_pending_marker_missing_valid_and_corrupt(self):
        self.assertEqual(journal.pending_policy_update(self.root), '')
        p = self.root / journal.PENDING_REL
        p.parent.mkdir()
        p.write_text(json.dumps({'schema': journal.SCHEMA, 'transaction_id': 'POLICY-TEST'}))
        self.assertEqual(journal.pending_policy_update(self.root), 'POLICY-TEST')
        p.write_text('{invalid')
        self.assertEqual(journal.pending_policy_update(self.root), 'CORRUPT_PENDING_MARKER')

    def test_canonical_connection_never_creates_or_accepts_another_database(self):
        canonical = self.root / '.coord/state.sqlite'
        canonical.parent.mkdir()
        with self.assertRaises(journal.PolicyUpdateError):
            journal._connection(self.root, canonical)
        self.assertFalse(canonical.exists())
        with self.assertRaises(journal.PolicyUpdateError):
            journal._connection(self.root, self.root / 'other.sqlite')
        with sqlite3.connect(canonical) as conn:
            conn.execute('CREATE TABLE fixture(value INTEGER)')
        conn.close()
        before = canonical.read_bytes()
        conn = journal._connection(self.root, canonical)
        try:
            self.assertEqual(conn.execute('PRAGMA busy_timeout').fetchone()[0], 5000)
        finally:
            conn.close()
        self.assertEqual(canonical.read_bytes(), before)
        self.assertLess(len(before), 1 << 20)

    def test_task_contract_excludes_runtime_but_keeps_scientific_scope(self):
        fields = ('task_class', 'target', 'read_set', 'write_set', 'deliverable', 'acceptance',
                  'depends_on', 'build_depends_on', 'lane', 'route_id', 'theorem_id',
                  'hypothesis_slice', 'expected_artifact', 'independent_verification', 'value_basis', 'value_ref')
        row = {key: key for key in fields}
        row['jsonl_raw'] = json.dumps({'state': 'RUNNING', 'owner_run_id': 'R',
                                      'hypothesis_slice': 'original group', 'independent_verification': True})
        out = journal._task_contract(row)
        self.assertEqual(out['raw'], {'hypothesis_slice': 'original group', 'independent_verification': True})
        self.assertEqual(out['columns']['hypothesis_slice'], 'hypothesis_slice')

    def test_exact_policy_replacement_preserves_other_fields_and_comments(self):
        actual = journal._replacement(CONFIG, self.request)
        self.assertEqual(actual, CONFIG.replace(b'EXPLORATION=false', b'EXPLORATION=true'))
        self.assertEqual(tomllib.loads(actual.decode())['lake']['LAKE_MAX_CAPACITY'], 1)

    def test_policy_compare_and_swap_rejects_wrong_sha(self):
        self.request['expected_policy_sha256'] = '0' * 64
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'POLICY_SHA_MISMATCH'):
            journal._replacement(CONFIG, self.request)

    def test_policy_replacement_refuses_boolean_alias_integer(self):
        self.request['updates']['NEW_THEOREM_EXPLORATION'] = 1
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'POLICY_VALUES_MUST_BE_BOOLEANS'):
            journal._replacement(CONFIG, self.request)

    def test_policy_replacement_keeps_original_allowlist(self):
        self.request['updates'] = {'LAKE_MAX_CAPACITY': True}
        self.request['expected_values'] = {'LAKE_MAX_CAPACITY': False}
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'POLICY_KEY_NOT_ALLOWLISTED'):
            journal._replacement(CONFIG, self.request)

    def test_original_journal_schema_and_digest_are_readable(self):
        record = self.record()
        path = self.write_record(record)
        self.assertEqual(journal._read_journal(self.root, 'POLICY-TEST'), (path, record))

    def test_journal_binding_tamper_refused(self):
        record = self.record()
        self.write_record(record)
        record['owner_binding']['fixture'] = False
        self.write_record(record, reseal=False)
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'JOURNAL_BINDING_MISMATCH'):
            journal._read_journal(self.root, 'POLICY-TEST')

    def test_resealed_corrupt_before_image_refused(self):
        record = self.record()
        record['before_base64'] = base64.b64encode(b'changed').decode()
        self.write_record(record)
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'BEFORE_IMAGE_CORRUPT'):
            journal._read_journal(self.root, 'POLICY-TEST')

    def test_resealed_wrong_after_image_refused(self):
        record = self.record()
        record['after_sha256'] = '0' * 64
        self.write_record(record)
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'AFTER_IMAGE_MISMATCH'):
            journal._read_journal(self.root, 'POLICY-TEST')

    def test_resealed_projection_scope_escape_refused(self):
        record = self.record()
        record['projection_snapshots'] = {'article/protected.tex': None}
        self.write_record(record)
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'PROJECTION_SNAPSHOT_PATH_NOT_ALLOWED'):
            journal._read_journal(self.root, 'POLICY-TEST')

    def resource_request(self):
        res = journal.resources
        old = {'SCHEMA': res.SCHEMA, 'ENABLED': True,
               **{key: limits[0] for key, limits in res.INTEGER_RANGES.items()}}
        old.update(RESERVE_PHYSICAL_BYTES=3 << 30, RESERVE_COMMIT_BYTES=4 << 30,
                   RESERVE_DISK_BYTES=2 << 30, MAX_DURATION_SECONDS=900)
        lines = ['[build_resources]', 'SCHEMA=' + json.dumps(old['SCHEMA']), 'ENABLED=true']
        lines.extend(key + '=' + str(old[key]) for key in res.INTEGER_RANGES)
        raw = ('\n'.join(lines) + '\n').encode()
        request = {'schema': res.POLICY_REQUEST_SCHEMA, 'task_id': journal.R126_RESOURCE_TASK,
                   'reason': 'authorized removal of old wall cap', 'expected_policy_sha256': journal._digest(raw),
                   'expected_resource_policy': old, 'resource_policy': dict(old, MAX_DURATION_SECONDS=0)}
        return raw, request

    def test_original_r126_resource_policy_contract_is_preserved(self):
        raw, request = self.resource_request()
        actual = tomllib.loads(journal._replacement(raw, request).decode())['build_resources']
        self.assertEqual(actual, request['resource_policy'])
        self.assertEqual(actual['RESERVE_PHYSICAL_BYTES'], 3 << 30)

    def test_r126_resource_contract_refuses_extra_capacity_change(self):
        raw, request = self.resource_request()
        request['resource_policy']['MAX_PROCESS_PRIVATE_BYTES'] += 1
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'R126_ONLY_900_TO_ZERO'):
            journal._replacement(raw, request)

    def test_r126_resource_contract_refuses_lower_physical_reserve(self):
        raw, request = self.resource_request()
        request['expected_resource_policy']['RESERVE_PHYSICAL_BYTES'] = 0
        request['resource_policy']['RESERVE_PHYSICAL_BYTES'] = 0
        with self.assertRaisesRegex(journal.PolicyUpdateError, 'R126_ONLY_900_TO_ZERO'):
            journal._replacement(raw, request)

    def test_service_imports_no_main_controller(self):
        self.assertFalse(_SERVICE_IMPORTS & {'policy_update', 'builds', 'tasks',
                                             'operations', 'transactions', 'stage_policy', 'snapshot'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
