"""Main entry/receipt fixtures. No native interval or mathematical proof is invented."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import ancestor_kernel as ancestor
import build_input_manifest as inputs
import certification_observe as observe
import certification_task_contract as contracts
import main_cli
import metadata_observer_inputs as capsule
import test_ancestor_kernel as old_tests
from test_ancestor_task_inputs import AncestorFixture


class AncestorEntryTests(AncestorFixture):
    def prepared(self):
        limits=self.document('limits.json',self.aq['limits'])
        # Card/consumer behavior given engineering qualification; no native authority.
        with patch.object(observe,'_producer_engineering_unpaid',return_value=[]) as engineering:
            answer=observe.prepare_ancestor_discover(self.root,self.conn,task_id=self.ancestor_id,
                producer_build_id=self.row['build_id'],reader_toolchain_snapshot=self.reader_ref['path'],
                producer_snapshot=self.producer_ref['path'],limits_path=limits['path'])
        engineering.assert_called_once()
        package=inputs.strict_json(inputs.read_bound(self.root,answer['package']))
        proposal=inputs.strict_json(inputs.read_bound(self.root,answer['admission']))
        return answer,package,proposal[0]['record']

    def test_complete_main_discover_entry_keeps_exact_planner_recipe_and_producer_roots(self):
        parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='command')
        main_cli.register_certification_command(sub)
        for phase in observe.ANCESTOR_PHASES:
            self.assertEqual(parser.parse_args(['certify-leaf',phase]).phase,phase)
        limits=self.document('limits.json',self.aq['limits'])
        args=parser.parse_args(['certify-leaf','prepare-ancestor-discover','--task',self.ancestor_id,
            '--build-id',self.row['build_id'],'--producer-snapshot',self.producer_ref['path'],
            '--reader-toolchain-snapshot',self.reader_ref['path'],'--ancestor-limits',limits['path']])
        args.root=str(self.root);args.db=str(self.root/'.coord/state.sqlite');args._control_plane='worker'
        with patch.object(observe,'connect_read_only') as connect:
            self.assertEqual(args.func(args),1);connect.assert_not_called()
        args._control_plane='main'
        with patch.object(observe,'connect_read_only',return_value=self.conn), \
             patch.object(observe,'_producer_engineering_unpaid',return_value=[]), \
             patch.object(observe,'emit') as emitted:
            self.assertEqual(args.func(args),0)
        answer=json.loads(emitted.call_args.args[0])
        self.assertFalse(answer['native_execution']);self.assertFalse(answer['mathematical_acceptance'])
        package=inputs.strict_json(inputs.read_bound(self.root,answer['package']))
        query=inputs.strict_json(inputs.read_bound(self.root,package['binding']['query']))
        self.assertEqual(query['requested_roots'],sorted(self.subject['fqns']))
        self.assertIn('/main/',package['binding']['query']['path'])
        self.assertEqual(package['source']['path'].rsplit('/',1)[-1],'bounded_inspector.lean')
        selected=capsule.plan(self.root,binding_value=package['binding'],build_kind='LEAN_FILE',
            target=package['source']['path'],source_fingerprint=package['source']['sha256'],environment={})
        recipe=capsule.data_api(package['binding']).execution_recipe(self.root,selected,build_id='B-entry-fixture')
        self.assertEqual(recipe['actual_command'][-3:], [str(self.root/package['source']['path']),'--setup',
                                                        str(self.root/package['binding']['reader_setup']['path'])])
        self.assertTrue(answer['package']['bytes']<30000 and answer['admission']['bytes']<30000)

    def test_actual_ancestor_card_rejects_mixed_kind_main_writes_and_fake_paid_fields(self):
        answer,package,card=self.prepared()
        parsed=contracts.parse_task(card)
        self.assertEqual(parsed['kind'],'ANCESTOR')
        self.assertFalse(parsed['native_authority']);self.assertFalse(parsed['mathematical_acceptance'])
        self.assertTrue(contracts.build_scope(card,package['source']['path'],'LEAN_FILE'))
        for key,value in [('native_qualified',True),('mathematical_acceptance',True),
                          ('artifact_metadata_inputs',self.binding)]:
            with self.assertRaises(ValueError):contracts.parse_task({**card,key:value})
        bad=copy.deepcopy(card);bad['write_set'].append(observe._ancestor_main_directory(self.ancestor_id))
        with self.assertRaisesRegex(ValueError,'EXACT_OWN_WRITE_SCOPE'):contracts.parse_task(bad)
        # An old OBSERVE ID cannot carry the new schema under a convenient name.
        bad=copy.deepcopy(card);bad['task_id']=bad['task_id'].replace('-ANCESTOR-','-OBSERVE-')
        bad['route_key']=bad['route_key'].replace(':ANCESTOR:',':OBSERVE:')
        with self.assertRaises(ValueError):contracts.parse_task(bad)
        self.assertFalse(contracts.build_scope(card,package['source']['path'],'LAKE_MODULE'))

    def test_discovery_parser_and_receipt_cannot_pay_replay(self):
        answer,package,_=self.prepared()
        q,mods,rows=old_tests.fixture()
        parsed=ancestor.parse_output(old_tests.wire(q,mods,rows),query=q,require_replay=False)
        with self.assertRaisesRegex(ValueError,'DISCOVERY_IS_NOT_REPLAY'):
            ancestor.parse_output(old_tests.wire(q,mods,rows),query=q,require_replay=True)
        directory=contracts.parse_task(inputs.strict_json(inputs.read_bound(self.root,answer['admission']))[0]['record'])['directory']
        context={'reference':answer['package'],'package':package,'directory':directory,
            'parsed':parsed,'producer':self.producer,'native':{'stdout':self.producer['observation']['verified_stdout'],
                                    'build_pass_event':{'event_id':17}}}
        # Given native context and engineering qualification; receipt semantics remain real.
        with patch.object(observe,'_ancestor_context',return_value=context) as checked, \
             patch.object(observe,'_producer_engineering_unpaid',return_value=[]) as engineering, \
             patch.object(ancestor,'validate_result') as final:
            result=observe.qualify_ancestor_discover(self.root,self.conn,package_path=answer['package']['path'],build_id='B-fixture')
            checked.assert_called_once_with(self.root,self.conn,package_path=answer['package']['path'],build_id='B-fixture',mode='DISCOVER')
            final.assert_not_called()
            engineering.assert_called_once_with(self.root,self.producer)
        value=inputs.strict_json(inputs.read_bound(self.root,result['receipt']))
        for key in ('fresh_kernel_replay','ancestor_kernel_qualified','mathematical_acceptance'):
            self.assertIs(value[key],False)
        self.assertEqual(value['l2'],'UNPAID_REPLAY')
        self.assertLess(result['receipt']['bytes'],30000)

    def test_replay_issuance_must_pass_original_validator_and_preserve_actual_after(self):
        answer,package,_=self.prepared()
        main_dir=observe._ancestor_main_directory(self.ancestor_id)
        before=observe.service._write(self.root,main_dir+'before.json',{'synthetic_snapshot_fixture':True})
        snapshot={'synthetic_snapshot_fixture':'after','captured_at':'2026-11-27T01:00:00+00:00'}
        context={'reference':answer['package'],'package':package,'directory':contracts.parse_task(
            inputs.strict_json(inputs.read_bound(self.root,answer['admission']))[0]['record'])['directory'],
            'phase':{'before':before},'query':self.aq,'producer':self.producer,
            'parsed':{'counts':{'declarations':1},'closure_sha256':'b'*64},
            'native':{'stdout':self.producer['observation']['verified_stdout'],'build_pass_event':{'event_id':17}}}
        # Even a forged true summary from a caller cannot skip the original final
        # validator. Its rejection leaves the actual input/evidence files intact.
        with patch.object(observe,'_ancestor_context',return_value=context), \
             patch.object(observe,'_producer_engineering_unpaid',return_value=[]) as engineering, \
             patch.object(ancestor,'capture_inputs',return_value=snapshot) as capture, \
             patch.object(ancestor,'validate_result',side_effect=ValueError('actual replay rejected')) as final:
            with self.assertRaisesRegex(ValueError,'actual replay rejected'):
                observe.qualify_ancestor_replay(self.root,self.conn,package_path=answer['package']['path'],build_id='B-fixture')
            capture.assert_called_once_with(self.root,context['parsed'],schema=ancestor.SNAPSHOT_SCHEMA_V2)
            self.assertTrue(final.call_args.kwargs['strict_issuance'])
            engineering.assert_called_once_with(self.root,self.producer)
        after=self.root/(main_dir+'after.json');original=after.read_bytes()
        self.assertFalse((self.root/context['directory']/'result.json').exists())
        with patch.object(observe,'_ancestor_context',return_value=context), \
             patch.object(observe,'_producer_engineering_unpaid',return_value=[]) as engineering, \
             patch.object(ancestor,'capture_inputs') as capture, \
             patch.object(ancestor,'validate_result',side_effect=ValueError('still rejected')):
            with self.assertRaisesRegex(ValueError,'still rejected'):
                observe.qualify_ancestor_replay(self.root,self.conn,package_path=answer['package']['path'],build_id='B-fixture')
            capture.assert_not_called()
            engineering.assert_called_once_with(self.root,self.producer)
        self.assertEqual(after.read_bytes(),original)


if __name__=='__main__':unittest.main()
