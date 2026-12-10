from copy import deepcopy
import json
from pathlib import Path
import unittest

from late_native_execution_r12 import check_execution


class OriginalNativeCompletion(unittest.TestCase):
    def setUp(self):
        fixture=Path(__file__).with_name('incident.json')
        if not fixture.exists():
            fixture=Path(__file__).resolve().parents[2]/'work/session/R12-20261119/squeeze-deferred-native-publication/final01/incident.json'
        raw=fixture.read_bytes()
        import hashlib
        self.assertEqual(hashlib.sha256(raw).hexdigest(), '1708a698f0498717a942c3f493246083b45ce3acb1a6be2748e68441bb3ae340')
        self.x=json.loads(raw)
        refs = self.x['refs']
        self.term = dict(terminal=True, child_returncode=0, resource_quiescence_qualified=True,
            original_wait=refs['.ordinary.wait.json'],resource_observation={'binding': refs['.resources.json']},
            module_artifact_observation=dict(origin_observation='NEW_NATIVE_LEAF_OUTPUT', current=True,
                binding=refs['.module.outputs.json'],before=refs['.module.before.json']))

    def check(self, x=None, t=None):
        x = self.x if x is None else x
        return check_execution(x['row'], x['data'], x['refs'], x['grant'], x['lease'], t or self.term)

    def test_original_complete_before_expiry(self):
        actual = self.check()
        self.assertEqual(actual['native_finished_at'], '2026-11-19T19:04:36.705238+00:00')
        self.assertEqual(actual['map']['files'], 56097)
        self.assertEqual(actual['stage']['bytes'], 998464)

    def test_late_metadata_cannot_borrow_child_wait(self):
        self.x['lease']['expires_at'] = '2026-11-19T19:03:00+00:00'
        with self.assertRaisesRegex(ValueError,'FINISHED_WITHIN'):
            self.check()

    def test_equal_at_expiry_and_malformed_date(self):
        for stamp in [self.x['data']['.metadata.json']['finished_at_utc'],'2026-11-19T19:22:00','not a time']:
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                self.x['lease']['expires_at'] = stamp
                self.check()

    def test_original_input_outputs_identities_wait_and_quiescence(self):
        two = [
            ('.metadata.json', 'state', 'PREPARED'), ('.metadata.json','returncode',False),
            ('.metadata.json','module_artifacts',{}), ('.metadata.json','inputs_after',[]),
            ('.module.outputs.json','artifact_map_before_and_after',{}), ('.module.outputs.json','grant',{}),
            ('.module.outputs.json','setup_snapshot',{}), ('.module.outputs.json','before',{}),
            ('.module.outputs.json','subject_sha256','0'*64), ('.module.outputs.json','original_wait',{}),
            ('.ordinary.wait.json','creation_filetime_100ns',1),('.ordinary.wait.json','supervisor_pid',18232),
            ('.ordinary.wait.json','actual_child_exit_code',1), ('.ordinary.wait.json','basis','POLL'),
            ('.ordinary.launch.json','child_pid',18816), ('resource','errors',['missing sample']),
            ('resource','remaining_descendant_pids',[123]),('resource','reason','PHYSICAL_RESERVE'),
            ('resource','owned_descendants_quiescent',False), ('.metadata.json','finished_at_utc','2026-11-19T19:00:27Z')]
        for record, key, bad in two:
            x = deepcopy(self.x)
            x['data'][record][key]=bad
            with self.subTest(record=record,key=key), self.assertRaises(ValueError):
                self.check(x)

    def test_original_and_publication_roles_must_remain_distinct(self):
        for field in ['terminal','resource_quiescence_qualified']:
            t=deepcopy(self.term)
            t[field]=False
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(t=t)

    def test_no_caller_selected_source_or_stage(self):
        for k in ['source_fingerprint','content_key','build_id','validated_target','run_id','pid']:
            x=deepcopy(self.x)
            x['row'][k]='wrong'
            with self.subTest(k=k), self.assertRaises(ValueError):
                self.check(x)
