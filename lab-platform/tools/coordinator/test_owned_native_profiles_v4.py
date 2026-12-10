"""Exact historical source vectors plus the current producer-only V4 extension."""
import hashlib
import json
import unittest

import metadata_observer_inputs as observer
import native_data_contracts as contracts
import owned_native_inputs as inputs
from test_owned_native_evidence import GOLDEN


class ProducerV4Tests(unittest.TestCase):
    def test_all_fourteen_recorded_vectors_keep_exact_membership_and_order(self):
        for case in GOLDEN:
            with self.subTest(kind=case['kind'], profile=case['profile']):
                value = inputs._owned_lean_inputs(case['kind'], case['target'], input_profile=case['profile'])
                self.assertEqual(len(value), case['count'])
                self.assertEqual(hashlib.sha256(json.dumps(value, separators=(',', ':')).encode()).hexdigest(),
                                 case['sha256'])

    def test_current_v4_adds_only_real_producer_and_planning_sources(self):
        added = tuple('tools/coordinator/' + name for name in (
            'owned_native_inputs.py', 'owned_native_records.py', 'planning_input_paths.py'))
        for kind, target in (('LEAN_FILE', 'work/session/native-evidence-fixture/observer.lean'),
                             ('LAKE_MODULE', 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional')):
            with self.subTest(kind=kind):
                old = inputs._owned_lean_inputs(kind, target, input_profile='OWNED_LEAN_PRODUCER_INPUTS_V3')
                current = inputs._owned_lean_inputs(kind, target, input_profile="OWNED_LEAN_PRODUCER_INPUTS_V4")
                self.assertEqual(current, (*old[:-1], *added, old[-1]))
                self.assertEqual(len(current), len(set(current)))

    def test_postrun_consumers_never_reenter_native_producer_identity(self):
        current = inputs._owned_lean_inputs('LEAN_FILE', 'work/session/native-evidence-fixture/observer.lean',
                                            input_profile='OWNED_LEAN_PRODUCER_INPUTS_V4')
        consumers = ('owned_native_evidence.py', 'owned_job_evidence.py', 'certification_observe.py',
                     'certification_service.py', 'certification_negative.py', 'theorem_tree_lineage.py')
        for name in consumers:
            with self.subTest(name=name):
                self.assertNotIn('tools/coordinator/' + name, current)

    def test_exact_profile_table_retains_v2_v3_and_all_typed_data_modes(self):
        self.assertTrue(frozenset({
            'OWNED_LEAN_PRODUCER_INPUTS_V2', 'OWNED_LEAN_PRODUCER_INPUTS_V3',
            'OWNED_LEAN_PRODUCER_INPUTS_V4'}) <= observer.PRODUCER_INPUT_PROFILES)
        for schema in (observer.headers.TASK_SCHEMA, observer.TASK_SCHEMA, contracts.NEGATIVE_TASK_SCHEMA):
            for profile in observer.PRODUCER_INPUT_PROFILES:
                with self.subTest(schema=schema, profile=profile):
                    self.assertTrue(observer.input_profile_allows({'schema': schema}, profile))
        for bad in ('OWNED_LEAN_PRODUCER_INPUTS_V4_UNREGISTERED', '', True, None):
            self.assertFalse(observer.input_profile_allows(None, bad))


if __name__ == '__main__':
    unittest.main()
