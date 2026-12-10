"""Actual R14 parser + transaction pre-write routing; no production IO or DB."""
from __future__ import annotations
import copy
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import transactions as tx
import transaction_validation as validation

import certification_task_contract as contracts
import native_data_contracts as data_contracts
from task_admission_identity import (TASK_LEDGER, canonical_admission_transaction_id,
    maintenance_admission_errors, maintenance_admission_identity)



def fixture(kind='OBSERVE'):
    task_id = 'TASK-FRONTIER-20261128-R122-P02-R140-' + kind + '-IDENTITY-REGRESSION'
    directory = 'work/session/R14-20261128/' + kind.lower() + '-identity-regression/'
    target = directory + 'bounded_inspector.lean'
    schema, fields, field = {
        'HEADER': (data_contracts.HEADER_TASK_SCHEMA, data_contracts.HEADER_REFERENCE_FIELDS, 'artifact_header_inputs'),
        'OBSERVE': (data_contracts.METADATA_TASK_SCHEMA, data_contracts.METADATA_REFERENCE_FIELDS, 'artifact_metadata_inputs'),
        'NEGATIVE': (data_contracts.NEGATIVE_TASK_SCHEMA, data_contracts.NEGATIVE_REFERENCE_FIELDS, 'artifact_negative_inputs'),
    }[kind]
    refs = {key: {'path': directory + key + '.json', 'bytes': 2, 'sha256': 'a' * 64}
            for key in fields}
    statement = {'path': directory + 'frozen_statement.json', 'bytes': 2, 'sha256': 'b' * 64}
    pins = [{'path': target, 'sha256': 'c' * 64},
            *({'path': ref['path'], 'sha256': ref['sha256']} for ref in refs.values())]
    card = dict(task_id=task_id, requirement_ids=['REQ-FPG-063', 'REQ-FPG-064'],
        authorization_ref=contracts.PLAN, value_ref=contracts.PLAN, owner_role='CHILD_WORKER',
        promotion_candidate='NO', route_key='R140_CERTIFICATION:REQ-FPG-064:' + kind + ':IDENTITY-REGRESSION',
        expected_artifact=directory + 'result.json', target=target, lane='verification',
        task_class='INTEGRATION', build_class='B1', requires_proof_route=False, independent_verification=False,
        source_bindings=pins, write_set=[directory, 'work/resume/' + task_id + '.md'],
        **{field: {'schema': schema, **refs}})
    if kind == 'OBSERVE':
        pins.append({'path': statement['path'], 'sha256': statement['sha256']})
        card['certification_subject'] = dict(schema=contracts.SUBJECT_SCHEMA, asset_id='identity-fixture',
            fqns=['FinitePGroups.identityFixture'], frozen_statement=statement, source_grade='TECHNICAL_HELPER')
    card['read_set'] = [contracts.PLAN, contracts.ENTRY, contracts.REQUIREMENTS, contracts.MINIMAL_CONTRACT,
                        *(pin['path'] for pin in pins)]
    return card




class R14AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.card = fixture()
        self.operations = [{'op': 'CREATE_FOLLOWUP_TASK', 'record': self.card}]
        self.txid = canonical_admission_transaction_id(self.card['task_id'])
        self.record = dict(transaction_id=self.txid, task_id=self.card['task_id'],
                           operations=self.operations, expected_writes=[TASK_LEDGER])

    def test_all_existing_typed_reader_contracts_use_the_same_canonical_consumer_id(self):
        for kind in ('HEADER', 'OBSERVE', 'NEGATIVE'):
            card = fixture(kind)
            with self.subTest(kind=kind):
                parsed = contracts.parse_task(card)
                self.assertFalse(parsed['native_authority'])
                self.assertEqual(validation._admission_identity([
                    {'op': 'CREATE_FOLLOWUP_TASK', 'record': card}]),
                    (card['task_id'], canonical_admission_transaction_id(card['task_id'])))

    def test_real_strict_parser_rejects_changed_role_pin_scope_and_execution_override(self):
        for field, value in (('owner_role', 'MAIN_INLINE'), ('source_bindings', []),
                             ('write_set', ['work/']), ('native_authority', True)):
            card = copy.deepcopy(self.card)
            # The public forbidden field is native_execution, not an invented alias.
            card['native_execution' if field == 'native_authority' else field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validation._admission_identity([{'op': 'CREATE_FOLLOWUP_TASK', 'record': card}])

    def test_reserved_malformed_task_and_alias_operation_fail_closed(self):
        card = copy.deepcopy(self.card)
        card['task_id'] += '-'
        with self.assertRaisesRegex(ValueError, 'TASK_ID'):
            validation._admission_identity([{'op': 'CREATE_FOLLOWUP_TASK', 'record': card}])
        for operation in ({'operation': 'CREATE_FOLLOWUP_TASK', 'record': self.card},
                          {'op': 'create_followup_task', 'record': self.card}):
            with self.assertRaisesRegex(ValueError, 'CANONICAL_OPERATION_REQUIRED'):
                validation._admission_identity([operation])

    def test_combined_admissions_extra_writes_wrong_task_and_wrong_id_refuse(self):
        for field, value, error in (
            ('operations', self.operations * 2, 'SINGLE_CREATE_REQUIRED'),
            ('expected_writes', [TASK_LEDGER, 'docs/registry/extra.json'], 'EXACT_TASK_LEDGER_REQUIRED'),
            ('task_id', self.card['task_id'] + '-OTHER', 'TASK_ID_MISMATCH'),
            ('transaction_id', 'TX-RANDOM', 'TRANSACTION_ID_REQUIRED')):
            with self.subTest(field=field):
                self.assertTrue(any(error in reason for reason in validation._admission_errors({**self.record, field: value})))

    def test_generic_and_existing_maintenance_contracts_retain_their_semantics(self):
        self.assertIsNone(validation._admission_identity([
            {'op': 'CREATE_FOLLOWUP_TASK', 'record': {'task_id': 'TASK-OTHER'}}]))
        self.assertEqual(validation._admission_errors({'operations': [], 'transaction_id': 'TX-OTHER'}), [])
        task = self.card['task_id'].replace('-OBSERVE-', '-MAINTENANCE-')
        ops = [{'op': 'CREATE_FOLLOWUP_TASK', 'record': {'task_id': task}}]
        self.assertEqual(validation._admission_identity(ops), maintenance_admission_identity(ops))
        value = dict(operations=ops, task_id=task, transaction_id='TX-WRONG', expected_writes=[TASK_LEDGER])
        self.assertEqual(validation._admission_errors(value), maintenance_admission_errors(value))

    def command(self, *, transaction_id=None, card=None):
        class PathReached(RuntimeError):
            pass
        seen, messages = [], []
        def path(_root, txid):
            seen.append(txid)
            raise PathReached(txid)
        connect = Mock(side_effect=AssertionError('DB opened before identity checks'))
        card = card or self.card
        args = SimpleNamespace(root='.', db='private-never-opened.sqlite', transaction_action='create',
            transaction_id=transaction_id, expected_writes=json.dumps([TASK_LEDGER]), handoff='',
            preconditions='[]', postconditions='[]', operations=json.dumps([{'op': 'CREATE_FOLLOWUP_TASK', 'record': card}]),
            task_id=card['task_id'], actor='main', _control_plane='main')
        with patch.object(tx, 'transaction_path', side_effect=path), \
             patch.object(tx, 'connect', connect), \
             patch.object(tx, 'emit', side_effect=messages.append), \
             patch.object(tx, 'emit_err', side_effect=messages.append):
            try:
                rc = tx.cmd_transaction(args)
            except PathReached:
                rc = 'PATH_REACHED'
        connect.assert_not_called()
        return rc, seen, messages

    def test_create_without_id_derives_canonical_before_any_path_or_database_write(self):
        rc, seen, _messages = self.command()
        self.assertEqual((rc, seen), ('PATH_REACHED', [self.txid]))

    def test_explicit_wrong_id_and_invalid_r14_card_stop_before_path_and_database(self):
        rc, seen, messages = self.command(transaction_id='TX-RANDOM')
        self.assertEqual((rc, seen), (1, []))
        self.assertTrue(any('R14_ADMISSION_TRANSACTION_ID_REQUIRED' in msg for msg in messages))
        card = copy.deepcopy(self.card)
        card['owner_role'] = 'MAIN_INLINE'
        rc, seen, messages = self.command(card=card)
        self.assertEqual((rc, seen), (1, []))
        self.assertTrue(any('CURRENT_AUTHORIZATION_SHAPE' in msg for msg in messages))

    def test_generic_create_still_uses_an_unrelated_generated_transaction_id(self):
        rc, seen, _messages = self.command(card={'task_id': 'TASK-ORDINARY'})
        self.assertEqual(rc, 'PATH_REACHED')
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].startswith('TX-'))
        self.assertNotEqual(seen[0], self.txid)


if __name__ == '__main__':
    unittest.main()
