"""Exact historical vectors and actual V6 current-execution dependencies."""
import hashlib
import json
import unittest

import metadata_observer_inputs as observer
import native_data_contracts as contracts
import owned_native_inputs as inputs

GOLDEN = [{'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': None, 'sha256': '24dd5f099a0b03a1536552a456c6671bd4b65c38e4452cc198f5794cc102426a', 'count': 29}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_HEADER_DATA_INPUTS_V1', 'sha256': 'fd1c3239a0bdcc3ad1d9e1a6c868a43827eaf4013f8c70da69ed090b9a726071', 'count': 36}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_METADATA_DATA_INPUTS_V1', 'sha256': '720eaf9447467bf28244c0b954b1a5276e9b2bc6293b30d80e989bcbd8534c4d', 'count': 42}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1', 'sha256': '11854ce4e690e5c973b658a789ad23cdb68a51d58120203b7552adb7cc1c5ae6', 'count': 44}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_BUILD_RECORD_INPUTS_V1', 'sha256': '46ea291bcb444229adba117a51434e34118b06b2bb31a2715c96255701f07847', 'count': 46}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V2', 'sha256': 'f3f017a0ca956e71efdaf7ca34978b3b0f3afd21dd2905c1161b5a2d42210bf4', 'count': 46}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V3', 'sha256': '39cac6499bbd9ee456e1b5b5d29e287b3d669a77678be3fe3515fe83fc4b3775', 'count': 47}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': None, 'sha256': 'cb0f33484dffb2c99e44265e8a0fd35660f357bf193ba4234fbb35b3a966c904', 'count': 32}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_HEADER_DATA_INPUTS_V1', 'sha256': '573ca9fb5afcd7d9a673684087a7b56328523d53ae3c9751a6d62182f9960afb', 'count': 39}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_METADATA_DATA_INPUTS_V1', 'sha256': '55a1cbeac1e586e8b531f3e3fcf83c664da55dbfe7cdf096aa5c01b6213044e9', 'count': 45}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_NEGATIVE_DATA_INPUTS_V1', 'sha256': '49ef457e40df2f328a5fd9e54cb73fe242e485f54aca05847914e171776e15c9', 'count': 47}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_BUILD_RECORD_INPUTS_V1', 'sha256': '2964409c84297f306f65de265054084755cebab49922b644c728d5bed526596a', 'count': 49}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V2', 'sha256': 'c48a83d74837ed83650572f76c097e46e8cb02d971c991658ab224341cd06a24', 'count': 49}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V3', 'sha256': '292928895f7ed2f2489369bfad31c1e45b1d745c485f021a64590100833e456e', 'count': 50}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V4', 'count': 50, 'sha256': 'f7779c666f65bf37581146f4ecb49b28a93a16c8718c483785f920cbc6a7bc83'}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V4', 'count': 53, 'sha256': '20a8df5e9125c0144f15c40e1f42843e278863bf8ac31e548269d736d6c7571a'}, {'kind': 'LEAN_FILE', 'target': 'work/session/native-evidence-fixture/observer.lean', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V5', 'count': 52, 'sha256': '274c4a090d87d9e8d08dfd95158f73678da662f87450f14cf04733156c52ab17'}, {'kind': 'LAKE_MODULE', 'target': 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional', 'profile': 'OWNED_LEAN_PRODUCER_INPUTS_V5', 'count': 55, 'sha256': 'f4e8ad1cb21283f4f5fa7bdbfe635905bc935d17167cb2b6813578635a56fbb0'}]


class ProducerV6Tests(unittest.TestCase):
    def test_all_eighteen_prior_vectors_keep_exact_membership_and_order(self):
        for case in GOLDEN:
            with self.subTest(kind=case['kind'], profile=case['profile']):
                value = inputs._owned_lean_inputs(case['kind'], case['target'], input_profile=case['profile'])
                self.assertEqual(len(value), case['count'])
                self.assertEqual(hashlib.sha256(json.dumps(value, separators=(',', ':')).encode()).hexdigest(),
                                 case['sha256'])

    def test_v6_adds_actual_execution_owners_and_keeps_source_last(self):
        additions = tuple('tools/coordinator/' + name + '.py' for name in (
            'owned_build_authority', 'build_task_scope', 'self0_execution_contract',
            'build_intent_policy', 'build_neg_cache', 'ancestor_query_contract'))
        for kind, target in (('LEAN_FILE', 'work/session/native-evidence-fixture/observer.lean'),
                            ('LAKE_MODULE', 'FinitePGroups.FrontierR4.OriginalBinaryImplementerFunctional')):
            old = inputs._owned_lean_inputs(kind, target, input_profile='OWNED_LEAN_PRODUCER_INPUTS_V5')
            current = inputs._owned_lean_inputs(kind, target, input_profile="OWNED_LEAN_PRODUCER_INPUTS_V6")
            self.assertEqual(current, (*old[:-1], *additions, old[-1]))
            self.assertEqual(len(current), len(set(current)))
            self.assertIn('tools/coordinator/maintenance_journal.py', current)

    def test_postrun_and_recovery_consumers_do_not_invalidate_native_interval(self):
        value = inputs._owned_lean_inputs('LEAN_FILE', 'work/session/native-evidence-fixture/observer.lean', input_profile='OWNED_LEAN_PRODUCER_INPUTS_V6')
        for name in ('build_recovery', 'owned_native_evidence', 'owned_job_evidence',
                     'certification_service', 'certification_observe', 'certification_negative',
                     'negative_review_acceptance', 'review_run_identity', 'theorem_tree_lineage'):
            with self.subTest(module=name):
                self.assertNotIn('tools/coordinator/' + name + '.py', value)

    def test_current_and_historical_data_modes_are_explicit(self):
        self.assertEqual(observer.EXECUTION_PRODUCER_INPUT_PROFILE, 'OWNED_LEAN_PRODUCER_INPUTS_V6')
        self.assertEqual(contracts.HISTORICAL_PRODUCER_INPUT_PROFILES, frozenset(
            'OWNED_LEAN_PRODUCER_INPUTS_V' + str(v) for v in (2, 3, 4, 5, 6)))
        for profile in observer.PRODUCER_INPUT_PROFILES:
            for schema in (observer.headers.TASK_SCHEMA, observer.TASK_SCHEMA, contracts.NEGATIVE_TASK_SCHEMA):
                self.assertTrue(observer.input_profile_allows({'schema': schema}, profile))
        for bad in ('OWNED_LEAN_PRODUCER_INPUTS_V7_UNREGISTERED', '', True, None):
            self.assertFalse(observer.input_profile_allows(None, bad))


if __name__ == '__main__':
    unittest.main()
