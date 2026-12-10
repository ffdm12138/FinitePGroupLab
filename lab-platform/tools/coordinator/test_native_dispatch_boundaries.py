"""Private original records and Main composition; no Lean or live-ledger writes.

The process identities and resource receipt are synthetic fixtures. Only the
Windows resource-observer boundary is replaced; original native waits, raw-file
SHA, canonical vectors, Main events and publication inodes run their real code.
"""
from __future__ import annotations

import ast
import copy
from contextlib import closing, ExitStack
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import direct_native_evidence as publication
import legacy_native_evidence as legacy
import legacy_native_protocol as wire
import scoped_native_runtime as generation
import theorem_tree_leaf as leaf
from test_legacy_native_evidence import OriginalFixture, LegacyWireTests


class DirectFixture(OriginalFixture):
    def __init__(self, root, *, current=False, generation_name=None, named_r126=False):
        super().__init__(root)
        self.target = wire.NATIVE_PILOT
        self.module = self.target[:-5].replace('/', '.')
        self.row.update(build_kind='LEAN_FRESH_ARTIFACT', validated_target=self.target,
            **{'class': 'B2'}, resource_class='B2', state='DONE', tokens=0, exit_code=0,
            request_path='', source_request_id='MAIN-PRIVATE-DIRECT', finished_at=self.ts(7))
        fingerprint = {'direct_inputs': {'toolchain': {'fixture': 'not a native toolchain'}}}
        self.row['content_fingerprint'] = json.dumps(fingerprint)
        self.row['content_key'] = publication.fresh.canonical_hash(fingerprint)
        if generation_name is None:
            vector = (wire.recorded_current_inputs if current else wire.recorded_active_inputs)(
                'LEAN_FRESH_ARTIFACT', self.target)
        else:
            vector = wire.recorded_current_inputs('LEAN_FRESH_ARTIFACT', self.target,
                generation=generation_name, named_r126=named_r126)
        for relative in (*vector, self.target):
            self.write(relative, ('private:' + relative + '\n').encode())
        self.inputs = [self.ref(p) for p in (*vector, self.target)]
        if named_r126:
            # Synthetic archived source identities are data, never historical code.
            pins = generation.broker_modules(generation=generation_name)
            for item in self.inputs:
                if item["path"] in wire.R126_INPUTS:
                    item["sha256"] = pins[Path(item["path"]).stem]
                elif item["path"] == "tools/coordinator/scoped_native_execution.py":
                    item["sha256"] = generation.pin("scoped_native_execution.py",
                                                     generation=generation_name)
        for item in self.inputs:
            if item["path"] in tuple(p for p in generation.CURRENT_INPUTS if p not in generation.V4_INPUTS):
                item["sha256"] = generation.pin(Path(item["path"]).name)
        self.row['source_fingerprint'] = self.inputs[-1]['sha256']
        self.command = ['SCOPED_NATIVE_LEAF_V1', self.target]
        self.row['cmd'] = json.dumps(self.command)
        request = dict(schema_version='MAIN_STRUCTURED_BUILD_REQUEST_V1',
            request_id=self.row['source_request_id'], task_id=self.row['task_id'], run_id=self.row['run_id'],
            build_kind=self.row['build_kind'], validated_target=self.target,
            source_fingerprint=self.row['source_fingerprint'])
        self.row['source_request_sha256'] = hashlib.sha256(json.dumps(request, ensure_ascii=False,
            sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.job = wire.job_context(self.row)
        paths, _ = leaf.paths(self.root, self.bid, self.module)
        self.module_paths = paths
        self.stage = publication.fresh.fresh_output_dir(self.root, self.bid) / (self.module.replace('.', '/') + '.olean')
        self.destination = self.root / '.lake/build/lib/lean' / (self.module.replace('.', '/') + '.olean')
        self.write(self.stage.relative_to(self.root), b'private bytes: not an actual Lean artifact\n')
        self.destination.parent.mkdir(parents=True, exist_ok=True)
        os.link(self.stage, self.destination)
        self.write(paths['source'].relative_to(self.root), (self.root/self.target).read_bytes())
        self.write(paths['setup'].relative_to(self.root), b'{"private":"setup"}\n')
        self.actual_command = [self.exe, self.target, '-o', str(self.stage), '--setup', str(paths['setup']), '--json']
        self.before = dict(schema='SCOPED_LEAF_BEFORE_V1', job=self.job, source=self.inputs[-1],
            source_snapshot=self.ref(paths['source'].relative_to(self.root)),
            setup_snapshot=self.ref(paths['setup'].relative_to(self.root)), actual_command=self.actual_command,
            artifact_map={'private_fixture': True}, grant={'private_original_owner': True},
            single_native_head=dict(schema='DIRECT_LEAF_SINGLE_HEAD_JOB_V1', initial_members=[1101],
                flags=0x2308, limit=2, owner=dict(supervisor_pid=1101, active_process_limit=2,
                    kill_on_close=True, limit_flags=0x2308, breakaway_allowed=False,
                    job_handle_inherited=False, job_name=None)))
        self.before_ref = self.put(paths['before'], self.before)
        self.subject.update(job=self.job, canonical_command=self.command, actual_command=self.actual_command,
                            inputs_before=self.inputs, module_before=self.before_ref)
        self.subject_sha = publication.evidence_io._ordinary_lean_digest(self.subject)
        self.wait['subject_sha256'] = self.subject_sha
        wait_ref = self.save('wait', self.wait)
        self.launch['subject_sha256'] = self.subject_sha
        launch_ref = self.save('launch', self.launch)
        self.output = dict(schema='SCOPED_LEAF_NATIVE_OUTPUT_V1', before=self.before_ref,
            subject_sha256=self.subject_sha, build_id=self.bid, module=self.module,
            original_wait=wait_ref, source=self.before['source'], source_snapshot=self.before['source_snapshot'],
            setup_snapshot=self.before['setup_snapshot'], stage=self.ref(self.stage.relative_to(self.root)),
            output=self.ref(self.destination.relative_to(self.root)),
            artifact_map_before_and_after=self.before['artifact_map'], grant=self.before['grant'])
        self.output_ref = self.put(paths['output'], self.output)
        self.expected = dict(build_id=self.bid, output=self.output_ref)
        self.metadata.update(subject=self.subject, subject_sha256=self.subject_sha, original_wait=wait_ref,
            launch=launch_ref, inputs_after=self.inputs, module_artifacts=self.output_ref)
        self.save('metadata', self.metadata)
        self.context.update(job=self.job, inputs_before=self.inputs[:-1])
        self.context['supervisor_command'][3] = json.dumps(self.command, ensure_ascii=True)
        self.context['supervisor_command'][6] = json.dumps(self.job, ensure_ascii=True, sort_keys=True)
        context_ref = self.save('context', self.context)
        self.supervisor_launch['context_sha256'] = context_ref['sha256']
        supervisor_launch = self.save('supervisor_launch', self.supervisor_launch)
        self.controller_wait['context_sha256'] = context_ref['sha256']
        controller_wait = self.save('controller_wait', self.controller_wait)
        self.controller.update(job=self.job, context=context_ref, launch=supervisor_launch,
            original_wait=controller_wait, inputs_after=self.inputs[:-1])
        if named_r126:
            self.broker_descriptor = dict(schema="LIVE_PAID_INPUT_GROUP_R126",
                build_id=self.bid, owner={"synthetic": True},
                broker_sources=wire.recorded_r126_sources(self.inputs))
            self.controller["paid_input_batch"] = dict(
                owner={k: v for k, v in self.broker_descriptor.items()
                       if k not in ("build_id", "owner")}, phases=[])
        self.save('controller', self.controller)
        resource_path = self.root/'.coord/build_exit'/('private-resource-' + self.bid + '.json')
        resource_ref = self.put(resource_path, {'synthetic_resource_fixture': True})
        self.resource = dict(binding=resource_ref, reason='', owned_descendants_quiescent=True)
        self.lock = dict(schema=publication.records.lean_lock.SCHEMA, evidence_kind='ACQUIRED_HANDLE',
                         holder='BUILD:' + self.bid + ':B2')
        self.pub = dict(schema='SCOPED_NATIVE_LEAF_PUBLICATION_V1', build_id=self.bid,
            output=self.output_ref, original_wait=wait_ref, lock=self.lock,
            resource_observation=self.resource, stage=self.output['stage'], destination=self.output['output'])
        self.pub_path = publication.fresh.fresh_output_dir(self.root, self.bid)/'publication.json'
        pub_ref = self.put(self.pub_path, self.pub)
        self.observation = dict(binding=self.output_ref, before=self.before_ref, current=True,
            origin_observation='NEW_NATIVE_LEAF_OUTPUT', source_artifact_assurance='NEW_OUTPUT_OF_SCOPED_NATIVE_LEAN',
            fresh_kernel_replay=False, mathematical_acceptance=False)
        self.passed = dict(kind='BUILD_RESULT', actual_process_exit_code=0, exit_code=0,
            resource_lock_released=True, resource_quiescence_qualified=True, stale_input=False,
            strict_inputs_current=True, content_key=self.row['content_key'],
            content_fingerprint=self.row['content_fingerprint'], ordinary_module_artifact_observation=self.observation,
            resource_observation=self.resource, ordinary_lean_original_wait=wait_ref, scoped_native_publication=pub_ref)
        with closing(sqlite3.connect(self.root/'.coord/state.sqlite')) as db, db:
            db.execute('DROP TABLE events')
            db.execute('CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type TEXT,build_id TEXT,'
                       'task_id TEXT,run_id TEXT,agent TEXT,payload TEXT)')
            grant = dict(resource_lock_receipt=self.lock, **{'class': 'B2'}, drain=True)
            if named_r126:
                grant["paid_input_batch"] = self.broker_descriptor
            db.execute('INSERT INTO events VALUES(1,?,?,?,?,?,?)', ('BUILD_GRANTED', self.bid,
                self.row['task_id'], self.row['run_id'], '', json.dumps(grant)))
            db.execute('INSERT INTO events VALUES(2,?,?,?,?,?,?)', ('BUILD_PASS', self.bid,
                self.row['task_id'], self.row['run_id'], '', json.dumps(self.passed)))

    def put(self, path, value):
        self.write(path.relative_to(self.root), leaf.canonical(value))
        return self.ref(path.relative_to(self.root))

    def update_pass(self):
        with closing(sqlite3.connect(self.root/'.coord/state.sqlite')) as db, db:
            db.execute('UPDATE events SET payload=? WHERE event_id=2', (json.dumps(self.passed),))


class DirectPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='direct-publication-private-')
        self.addCleanup(self.temp.cleanup)
        self.f = DirectFixture(Path(self.temp.name))
        self.scopes = ExitStack(); self.addCleanup(self.scopes.close)
        self.scopes.enter_context(patch.object(publication, '__file__', str(self.f.root/'tools/coordinator/direct_native_evidence.py')))
        self.scopes.enter_context(patch.object(legacy, 'check_source_origin', return_value=None))
        self.scopes.enter_context(patch.object(legacy.resources, 'validate_receipt', side_effect=lambda *a: self.f.resource))

    def read(self):
        with closing(sqlite3.connect(self.f.root/'.coord/state.sqlite')) as db:
            db.row_factory = sqlite3.Row
            return publication.read_publication(self.f.root, db, self.f.row, self.f.module, self.f.expected)

    def test_complete_original_interval_main_publication_has_no_current_math_authority(self):
        value = self.read()
        self.assertTrue(value['original_publication_verified'])
        self.assertTrue(value['interval']['original_interval_verified'])
        self.assertFalse(value['inputs_current']); self.assertFalse(value['mathematical_acceptance'])
        self.assertEqual(value['before'], self.f.before)

    def test_actual_request_hash_and_main_event_identity_are_required(self):
        for change in ('request', 'event'):
            with self.subTest(change=change):
                old = self.f.row['source_request_sha256']
                if change == 'request': self.f.row['source_request_sha256'] = '0'*64
                else:
                    with closing(sqlite3.connect(self.f.root/'.coord/state.sqlite')) as db, db:
                        db.execute("UPDATE events SET run_id='FOREIGN' WHERE event_id=2")
                with self.assertRaises(ValueError): self.read()
                self.f.row['source_request_sha256'] = old

    def test_later_actual_fail_cannot_reuse_old_pass(self):
        with closing(sqlite3.connect(self.f.root/'.coord/state.sqlite')) as db, db:
            db.execute('INSERT INTO events VALUES(3,?,?,?,?,?,?)', ('BUILD_FAIL', self.f.bid,
                self.f.row['task_id'], self.f.row['run_id'], '', '{}'))
        with self.assertRaisesRegex(ValueError, 'LATEST_ORIGINAL_PASS'): self.read()

    def test_actual_raw_stdout_and_original_wait_are_rechecked(self):
        self.f.write(self.f.rel('stdout'), b'changed raw output')
        with self.assertRaisesRegex(ValueError, 'RAW_OUTPUT_BINDING'): self.read()

    def test_equal_output_bytes_without_original_hardlink_are_rejected(self):
        content = self.f.destination.read_bytes()
        self.f.destination.unlink(); self.f.destination.write_bytes(content)
        with self.assertRaisesRegex(ValueError, 'PUBLISHED_ORIGINAL_OLEAN'): self.read()

    def test_main_output_binding_and_integer_exit_are_exact(self):
        for value in (False, 0.0, '0'):
            with self.subTest(value=value):
                self.f.passed['exit_code'] = value; self.f.update_pass()
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PASS_BINDING'): self.read()

    def test_source_snapshot_publication_and_resource_bytes_cannot_drift(self):
        for path in (self.f.module_paths['source'], self.f.pub_path,
                     self.f.root/self.f.resource['binding']['path']):
            old = path.read_bytes()
            with self.subTest(path=path.name):
                path.write_bytes(old + b' ')
                with self.assertRaises(ValueError): self.read()
                path.write_bytes(old)

    def test_single_head_job_and_original_grant_receipt_are_required(self):
        self.f.before['single_native_head']['owner']['breakaway_allowed'] = True
        self.f.before_ref = self.f.put(self.f.module_paths['before'], self.f.before)
        # Independent alteration fails at the original subject reference first.
        with self.assertRaises(ValueError): self.read()
        self.f.before['single_native_head']['owner']['breakaway_allowed'] = False
        self.f.put(self.f.module_paths['before'], self.f.before)
        with closing(sqlite3.connect(self.f.root/'.coord/state.sqlite')) as db, db:
            db.execute("UPDATE events SET payload='{}' WHERE event_id=1")
        with self.assertRaisesRegex(ValueError, 'PUBLISHED_ORIGINAL_OLEAN'): self.read()

    def test_final_actual_ref_read_rejects_mid_read_publication_mutation(self):
        original = leaf.file_bytes
        mutated = False
        def actual(root, path, *args, **kwargs):
            nonlocal mutated
            result = original(root, path, *args, **kwargs)
            if Path(path) == self.f.destination and not mutated:
                self.f.pub_path.write_bytes(self.f.pub_path.read_bytes() + b' '); mutated = True
            return result
        with patch.object(leaf, 'file_bytes', side_effect=actual):
            with self.assertRaises(ValueError): self.read()
        self.assertTrue(mutated)

    def test_current_generation_retains_all_original_native_waits(self):
        with tempfile.TemporaryDirectory(prefix='direct-current-private-') as directory:
            self.f = DirectFixture(Path(directory), current=True)
            with patch.object(publication, '__file__', str(self.f.root/'tools/coordinator/direct_native_evidence.py')):
                result = self.read()
        self.assertTrue(result['interval']['original_interval_verified'])
        self.assertFalse(result['mathematical_acceptance'])

    def test_high_consumer_still_requires_actual_current_domain_validation(self):
        import scoped_leaf_producer_r12 as direct
        fp = json.loads(self.f.row['content_fingerprint'])
        observation = dict(self.f.observation, current=False)
        with closing(sqlite3.connect(self.f.root/'.coord/state.sqlite')) as db:
            db.row_factory = sqlite3.Row
            with patch.object(direct, 'fingerprint_bound', return_value=True), \
                 patch.object(direct, 'command', return_value=self.f.actual_command), \
                 patch.object(direct.leaf, 'toolchain', return_value=fp['direct_inputs']['toolchain']), \
                 patch.object(direct, 'validate_recorded', return_value=observation) as current, \
                 patch.object(direct, '_verify_original_publication_owner') as owner:
                with self.assertRaisesRegex(ValueError, 'DIRECT_PRODUCER_TERMINAL'):
                    direct._recorded_native_publication(self.f.root, db, self.f.row, self.f.module, self.f.expected)
            current.assert_called_once(); owner.assert_not_called()

    def test_high_consumer_still_requires_original_owner_after_all_raw_joins(self):
        import scoped_leaf_producer_r12 as direct
        fp = json.loads(self.f.row['content_fingerprint'])
        with closing(sqlite3.connect(self.f.root/'.coord/state.sqlite')) as db:
            db.row_factory = sqlite3.Row
            with patch.object(direct, 'fingerprint_bound', return_value=True), \
                 patch.object(direct, 'command', return_value=self.f.actual_command), \
                 patch.object(direct.leaf, 'toolchain', return_value=fp['direct_inputs']['toolchain']), \
                 patch.object(direct, 'validate_recorded', return_value=dict(self.f.observation)), \
                 patch.object(direct, '_verify_original_publication_owner',
                              side_effect=ValueError('ORIGINAL_OWNER_AT_GRANT')) as owner:
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_OWNER_AT_GRANT'):
                    direct._recorded_native_publication(self.f.root, db, self.f.row, self.f.module, self.f.expected)
            owner.assert_called_once()
            def mutate_during_owner(*args):
                self.f.pub_path.write_bytes(self.f.pub_path.read_bytes() + b' ')
            with patch.object(direct, 'fingerprint_bound', return_value=True), \
                 patch.object(direct, 'command', return_value=self.f.actual_command), \
                 patch.object(direct.leaf, 'toolchain', return_value=fp['direct_inputs']['toolchain']), \
                 patch.object(direct, 'validate_recorded', return_value=dict(self.f.observation)), \
                 patch.object(direct, '_verify_original_publication_owner', side_effect=mutate_during_owner):
                with self.assertRaises(ValueError):
                    direct._recorded_native_publication(self.f.root, db, self.f.row, self.f.module, self.f.expected)


class MainNativeCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import main_cli
        cls.main = main_cli
        cls.root = Path(main_cli.__file__).resolve().parents[2]

    def test_actual_installed_modules_and_both_live_scope_users_agree(self):
        self.main._require_native_composition(self.root)

    def test_partial_scope_or_missing_engineering_gate_is_rejected(self):
        for module, name in ((self.main.worker_requests, 'task_scope_allows_build'),
                (self.main.build_broker, 'r128_science_build_scope'),
                (self.main.build_broker, '_owned_engineering_preack_barrier')):
            with self.subTest(name=name), patch.object(module, name, lambda *a: True):
                with self.assertRaises(self.main.PolicyError): self.main._require_native_composition(self.root)

    def test_foreign_module_or_gate_origin_is_rejected(self):
        with patch.object(self.main.worker_requests, '__file__', str(self.root/'foreign.py')):
            with self.assertRaisesRegex(self.main.PolicyError, 'MODULE_ORIGIN'):
                self.main._require_native_composition(self.root)
        with patch.object(self.main.build_broker, '_OWNED_ENGINEERING_SPEC_SCHEMA', 'OLD'):
            with self.assertRaisesRegex(self.main.PolicyError, 'SCHEMA_NOT_INSTALLED'):
                self.main._require_native_composition(self.root)

    def test_main_refuses_before_any_recovery_or_handler(self):
        handler = Mock(return_value=0)
        args = SimpleNamespace(root=self.root, db=self.root/'unused.sqlite', cmd='status', func=handler)
        with patch.object(self.main, 'configure_stdio'), patch.object(self.main, 'resolve_paths'), \
             patch.object(self.main, 'build_parser', return_value=SimpleNamespace(parse_args=lambda _: args)), \
             patch.object(self.main, 'emit_err'), patch.object(self.main, 'pending_stop_gate') as stop, \
             patch.object(self.main, 'reconcile_transaction_recovery') as recover, \
             patch.object(self.main.build_broker, '_owned_engineering_selection', None):
            self.assertEqual(self.main.main([]), 1)
        handler.assert_not_called(); stop.assert_not_called(); recover.assert_not_called()

    def test_real_composition_allows_actual_main_handler_once(self):
        handler = Mock(return_value=0)
        args = SimpleNamespace(root=self.root, db=self.root/'unused.sqlite', cmd='print-policy', func=handler)
        with patch.object(self.main, 'configure_stdio'), patch.object(self.main, 'resolve_paths'), \
             patch.object(self.main, 'build_parser', return_value=SimpleNamespace(parse_args=lambda _: args)), \
             patch.object(self.main, 'pending_stop_gate', return_value=''), \
             patch.object(self.main, 'pending_policy_update', return_value=''), \
             patch.object(self.main, 'passive_main_observation', return_value=True):
            self.assertEqual(self.main.main([]), 0)
        handler.assert_called_once_with(args)


class CurrentGenerationTests(unittest.TestCase):
    def test_science_registration_preserves_external_schema_and_real_source_sha(self):
        import scoped_leaf_producer_r12 as direct
        import science_native_grant_r131 as facade
        self.assertIs(facade.grant_owner, direct._science_grant_owner)
        with tempfile.TemporaryDirectory(prefix='grant-schema-private-') as folder:
            source = Path(folder)/'registration.py'; source.write_bytes(b'# actual private registration source\n')
            api = SimpleNamespace(__file__=str(source), SCHEMA='ACTUAL_REGISTRATION_SCHEMA',
                SUBJECT_FIELDS={'kind'}, KIND='PRIVATE_REGISTERED_OWNER',
                named_connection=lambda db: db, strict_json=json.loads)
            value = dict(kind=api.KIND, authority=dict(schema=api.SCHEMA, inputs={}, owner={},
                implementation_sha256=hashlib.sha256(source.read_bytes()).hexdigest()))
            with closing(sqlite3.connect(':memory:')) as db:
                db.row_factory = sqlite3.Row
                db.execute('CREATE TABLE events(task_id,run_id,event_type,agent,build_id,payload)')
                db.execute('INSERT INTO events VALUES(?,?,?,?,?,?)', ('T','R','PROGRESS','main','',json.dumps(value)))
                with patch('native_grant_evidence._science_registration_api', return_value=api):
                    self.assertEqual(facade._registration_event(db, 'T', 'R')[1], value)
                    source.write_bytes(b'# mutated registration source\n')
                    with self.assertRaisesRegex(ValueError, 'REGISTRATION_IMPLEMENTATION'):
                        facade._registration_event(db, 'T', 'R')

    def test_current_catalogue_matches_exact_installed_raw_bytes(self):
        here = Path(generation.__file__).resolve().parent
        for filename, expected in generation.CURRENT_PINS.items():
            with self.subTest(filename=filename):
                self.assertEqual(hashlib.sha256((here/filename).read_bytes()).hexdigest(), expected)

    def test_new_current_vector_keeps_old_member_order_and_private_marker(self):
        for flags in ({}, {'named_r126': True}, {'modern_self0': True}):
            target = wire._SELF0_TARGET if flags.get('modern_self0') else wire.NATIVE_PILOT
            old = wire.recorded_active_inputs('LEAN_FRESH_ARTIFACT', target, **flags)
            new = wire.recorded_current_inputs('LEAN_FRESH_ARTIFACT', target, **flags)
            self.assertEqual(tuple(p for p in new if p in old), old)
            self.assertEqual(new[-1], old[-1]); self.assertIn(generation.CURRENT_INPUTS[0], new)
            self.assertEqual(len(new), len(set(new)))

    def test_current_r126_generation_requires_marker_and_forbids_old_new_mix(self):
        group = generation.broker_modules()
        ordered = (group['scoped_leaf_producer_r126'], group['paid_batch_binding_r126'],
                   group['bounded_paid_input_batch_r126'], group['science_native_grant_r131'])
        refs = [dict(path=p, bytes=1, sha256=s) for p, s in zip(wire.R126_INPUTS, ordered)]
        with self.assertRaisesRegex(ValueError, 'SOURCE_GENERATION'): wire.recorded_r126_sources(refs)
        tagged = [*refs, *(dict(path=p, bytes=1, sha256='f'*64) for p in generation.CURRENT_INPUTS if p not in wire.R126_INPUTS)]
        for ref in tagged:
            if (ref["path"] == "tools/coordinator/scoped_native_execution.py"
                    or ref["path"] in tuple(p for p in generation.CURRENT_INPUTS if p not in generation.V4_INPUTS)):
                ref["sha256"] = generation.pin(Path(ref["path"]).name)
        self.assertEqual(wire.recorded_r126_sources(tagged), refs)
        tagged[0] = dict(tagged[0], sha256=wire._R126_ACTIVE_MODULES['scoped_leaf_producer_r126'])
        with self.assertRaisesRegex(ValueError, 'SOURCE_GENERATION'): wire.recorded_r126_sources(tagged)

    def test_old_ten_vectors_and_both_r126_maps_stay_unchanged(self):
        check = LegacyWireTests()
        check.test_all_ten_original_vectors_keep_exact_membership_and_order()
        check.test_each_r126_original_generation_is_exact_and_mixing_is_rejected()

    def test_lower_reader_never_imports_producers_or_main_or_accepts_paid_flag(self):
        source = Path(publication.__file__).read_text()
        tree = ast.parse(source)
        imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imports |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertTrue(imports.isdisjoint({'builds', 'build_runner', 'stage_policy', 'worker_protocol',
            'scoped_leaf_producer_r12', 'scoped_leaf_producer_r126', 'scoped_parent_setup_r12'}))
        self.assertNotIn('sys.modules', source); self.assertNotIn('import_module(', source)
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'read_publication')
        self.assertFalse(node.args.kwarg); self.assertFalse(node.args.kwonlyargs)
        here = Path(__file__).resolve().parent
        script = "import sys; sys.path.insert(0, " + repr(str(here)) + "); import build_runner; " \
                 "assert 'scoped_native_runtime' not in sys.modules; print('ORDINARY_RUNTIME_SEPARATE')"
        run = subprocess.run([sys.executable, '-B', '-X', 'utf8', '-c', script],
                             capture_output=True, text=True, check=True)
        self.assertEqual(run.stdout.strip(), 'ORDINARY_RUNTIME_SEPARATE')




_NATIVE_READER_SOURCE_EVIDENCE = []


def _read_original_fixture(fixture):
    """Use real current reader files/origins; replace only native resource observation."""
    import importlib.util
    with ExitStack() as scopes:
        for original in (wire, legacy, publication):
            source = Path(original.__file__).resolve()
            data = source.read_bytes()
            path = fixture.root / "tools/coordinator" / source.name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            spec = importlib.util.spec_from_file_location(original.__name__, path)
            module = importlib.util.module_from_spec(spec)
            scopes.enter_context(patch.dict(sys.modules, {original.__name__: module}))
            spec.loader.exec_module(module)
            digest = hashlib.sha256(data).hexdigest()
            generation.require_reader_implementation(module, path, data, digest)
            _NATIVE_READER_SOURCE_EVIDENCE.append(dict(module=module.__name__,
                path=str(path), bytes=len(data), sha256=digest, actual_source_code_bound=True))
        reader = module
        scopes.enter_context(patch.object(reader.legacy.resources, "validate_receipt",
                                          side_effect=lambda *args: fixture.resource))
        with closing(sqlite3.connect(fixture.root / ".coord/state.sqlite")) as db:
            db.row_factory = sqlite3.Row
            return reader.read_publication(
                fixture.root, db, fixture.row, fixture.module, fixture.expected)


class VersionedNativeIntervals(unittest.TestCase):
    def test_v2_v3_original_intervals_retain_all_native_joins(self):
        for name in (generation.HISTORICAL_GENERATION, generation.V3_GENERATION):
            with self.subTest(generation=name), tempfile.TemporaryDirectory(prefix="native-old-data-") as folder:
                fixture = DirectFixture(Path(folder), generation_name=name)
                result = _read_original_fixture(fixture)
                self.assertTrue(result["interval"]["original_interval_verified"])
                self.assertFalse(result["mathematical_acceptance"])
                self.assertLess((fixture.root / ".coord/state.sqlite").stat().st_size, 1 << 20)

    def test_v4_v5_full_r126_intervals_use_explicit_source_generation(self):
        for name in (generation.V4_GENERATION, generation.GENERATION):
            with self.subTest(generation=name), tempfile.TemporaryDirectory(prefix="native-current-data-") as folder:
                fixture = DirectFixture(Path(folder), generation_name=name, named_r126=True)
                self.assertEqual(generation.recorded_generation(fixture.inputs), name)
                archived = json.dumps(fixture.inputs, sort_keys=True)
                result = _read_original_fixture(fixture)
                self.assertTrue(result["interval"]["original_interval_verified"])
                self.assertFalse(result["mathematical_acceptance"])
                self.assertEqual(json.dumps(fixture.inputs, sort_keys=True), archived)
                self.assertLess((fixture.root / ".coord/state.sqlite").stat().st_size, 1 << 20)

    def test_v5_wait_raw_and_original_grant_source_tampering_is_rejected(self):
        for alteration in ("wait", "stdout", "grant-source"):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory(prefix="native-tamper-data-") as folder:
                fixture = DirectFixture(Path(folder),
                    generation_name=generation.GENERATION, named_r126=True)
                if alteration == "wait":
                    fixture.wait["actual_child_exit_code"] = 1
                    fixture.save("wait", fixture.wait)
                elif alteration == "stdout":
                    fixture.write(fixture.rel("stdout"), b"tampered original stream")
                else:
                    with closing(sqlite3.connect(fixture.root / ".coord/state.sqlite")) as db, db:
                        grant = json.loads(db.execute(
                            "SELECT payload FROM events WHERE event_id=1").fetchone()[0])
                        grant["paid_input_batch"]["broker_sources"][0]["sha256"] = "0" * 64
                        db.execute("UPDATE events SET payload=? WHERE event_id=1", (json.dumps(grant),))
                with self.assertRaises(ValueError):
                    _read_original_fixture(fixture)
                self.assertLess((fixture.root / ".coord/state.sqlite").stat().st_size, 1 << 20)


class FixedReaderCurrentnessTests(unittest.TestCase):
    def test_all_static_fixed_readers_bind_current_code_and_preserve_original_inputs(self):
        import native_parent_catalog as parent
        historical = parent._parent_reader_versions()
        self.assertEqual(set(historical), set(parent.CURRENT_PARENT_READERS))
        for key, previous in historical.items():
            with self.subTest(reader=key):
                reader = parent._current_parent_reader(key)
                schema = (parent.UNION_SCHEMA if key == "union_reader" else
                          next(iter(reader.SCHEMAS.values())) if key == "original_marked_reader" else reader.SCHEMA)
                original = {"schema": schema, key: dict(previous),
                            "mathematical_input": {"source": "unchanged", "olean": "unchanged"}}
                retained = copy.deepcopy(original)
                current = dict(original, **{key: dict(parent.CURRENT_PARENT_READERS[key])})
                self.assertTrue(parent.recorded_inputs_current(original, current))
                self.assertEqual(original, retained)
                self.assertTrue(parent.recorded_inputs_current(current, current))
                self.assertEqual(Path(reader.__file__).resolve().parent, Path(parent.__file__).resolve().parent)

    def test_fixed_reader_transition_rejects_unknown_mixed_and_math_drift(self):
        import native_parent_catalog as parent
        original = {"schema": parent.UNION_SCHEMA, "union_reader": dict(parent.UNION_READER),
                    "mathematical_input": {"source": "original", "parents": [1, 2]}}
        current = dict(original, union_reader=dict(parent.CURRENT_PARENT_READERS["union_reader"]))
        unknown = copy.deepcopy(original)
        unknown["union_reader"]["sha256"] = "0" * 64
        self.assertFalse(parent.recorded_inputs_current(unknown, current))
        malformed = copy.deepcopy(original)
        malformed["union_reader"]["bytes"] = True
        self.assertFalse(parent.recorded_inputs_current(malformed, current))
        mixed = dict(original, degree_two_reader=dict(parent.DEGREE_READER))
        mixed_current = dict(current, degree_two_reader=dict(parent.CURRENT_PARENT_READERS["degree_two_reader"]))
        self.assertFalse(parent.recorded_inputs_current(mixed, mixed_current))
        changed = copy.deepcopy(current)
        changed["mathematical_input"]["parents"].reverse()
        self.assertFalse(parent.recorded_inputs_current(original, changed))
        self.assertFalse(parent.recorded_inputs_current(original, dict(current, schema="UNAPPROVED_SCHEMA")))
        self.assertFalse(parent.recorded_inputs_current(original, original))


    def test_r12_and_r126_current_maps_keep_the_original_reader_reference(self):
        import native_parent_catalog as parent
        import scoped_leaf_producer_r12 as r12
        import scoped_native_execution as execution
        import native_artifact_map as maps
        cases = (
            ("original_marked_reader", "original_marked_reader", next(iter(parent.ORIGINAL_MARKED_TARGETS)), None),
            ("marked_reader", "marked_reader", "FinitePGroups/FrontierR4/PGroupActualCyclicFactorRestriction.lean", "marked_library"),
            ("degree_two_reader", "degree_reader", "FinitePGroups/FrontierR4/PGroupRegularDegreeTwoBound.lean", "degree_two_library"),
        )
        for owner, context, name, derived, mapper in (
                (maps, maps.R12, "_current_map_in_scope", "_derived", "artifact_map_digest"),
                (maps, maps.R126, "_current_map_in_scope", "_derived", "artifact_map_digest")):
            for key, loader, target, library in cases:
                with self.subTest(owner=owner.__name__, reader=key), ExitStack() as stack:
                    reader = getattr(parent, loader)()
                    stack.enter_context(patch.object(parent, loader, return_value=reader))
                    stack.enter_context(patch.object(owner, derived, return_value=object()))
                    if library is None:
                        stream = object()
                        projected = stack.enter_context(patch.object(reader, "map_inputs", return_value=([{"fixture": 1}], stream)))
                        mapped = stack.enter_context(patch.object(owner, mapper, return_value="SYNTHETIC_MAP"))
                    else:
                        proof = {"synthetic_library": key}
                        stack.enter_context(patch.object(reader, "proof", return_value=proof))
                        bound = stack.enter_context(patch.object(reader, "bound"))
                        stack.enter_context(patch.object(reader, "FacetStream", return_value=object()))
                        mapped = stack.enter_context(patch.object(owner, mapper, return_value="SYNTHETIC_MAP"))
                    for reference in (parent._parent_reader_versions()[key], parent.CURRENT_PARENT_READERS[key]):
                        inputs = {key: dict(reference)}
                        if library is not None:
                            inputs.update(schema=reader.SCHEMA, b1={}, parent={"fixture": 1}, derived_setup={})
                            inputs[library] = proof
                        kept = copy.deepcopy(inputs)
                        result = getattr(owner, name)(context, Path("synthetic-root"), target, inputs,
                                                       {"path": "setup.json"}, Path("pinned"))
                        self.assertEqual(inputs, kept)
                        if library is None:
                            self.assertEqual(result, "SYNTHETIC_MAP")
                            self.assertEqual(projected.call_args.args[-1], reference)
                            self.assertEqual(mapped.call_args.kwargs["parents"], [{"fixture": 1}])
                            self.assertIs(mapped.call_args.kwargs["library_stream"], stream)
                        else:
                            self.assertEqual(result, "SYNTHETIC_MAP")
                            self.assertEqual(bound.call_args.args[1:], (inputs["b1"], inputs["parent"], inputs["derived_setup"], inputs))
                            self.assertEqual(mapped.call_args.kwargs["parents"], [inputs["parent"]])
                    bad = dict(inputs, **{key: {"path": "unknown", "bytes": 1, "sha256": "0" * 64}})
                    with self.assertRaises(ValueError):
                        getattr(owner, name)(context, Path("synthetic-root"), target, bad,
                                             {"path": "setup.json"}, Path("pinned"))

    def test_current_refused_reader_binds_real_receipt_code_without_importing_controller(self):
        import failed_native_artifact_receipt_r12 as receipt
        import native_subject_registry as subjects
        root = Path(receipt.__file__).resolve().parents[2]
        controller = sys.modules.get("native_recovery_commands")
        value = receipt.implementation(root)
        self.assertEqual(len(value), 64)
        self.assertIs(sys.modules.get("native_recovery_commands"), controller)
        with tempfile.TemporaryDirectory(prefix="receipt-reader-root-") as folder:
            with self.assertRaisesRegex(ValueError, "REAL_RECEIPT_IMPLEMENTATION"):
                receipt.implementation(Path(folder))
        original_code = subjects.checked_native_event.__code__
        try:
            subjects.checked_native_event.__code__ = (lambda *args: None).__code__
            with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_LOADED_CODE"):
                receipt.implementation(root)
        finally:
            subjects.checked_native_event.__code__ = original_code
        self.assertIs(subjects.checked_native_event.__code__, original_code)


    def test_original_authorization_selects_identity_before_original_authority_joins(self):
        import failed_native_artifact_receipt_r12 as receipt
        old_digest, current_digest = "1" * 64, "2" * 64
        body = {"kind": receipt.AUTH, "scope": {"fixture": "identity-only"},
                "attempt": "synthetic-attempt", "generation": 0, "implementation_sha256": old_digest}
        event = {"event_id": receipt._ORIGINAL_AUTH_EVENT, "event_type": "PROGRESS", "agent": "main",
                 "build_id": receipt.BID, "object_id": "", "task_id": "SYNTHETIC-RECOVERY",
                 "run_id": "SYNTHETIC-NEW", "ts": "2026-11-01T00:00:01Z",
                 "payload": json.dumps(body, sort_keys=True)}
        original = copy.deepcopy(event)
        db = Mock()
        db.execute.side_effect = RuntimeError("SYNTHETIC_AUTHORITY_JOIN")
        failed = {"run_id": "SYNTHETIC-OLD", "finished_at": "2026-11-01T00:00:00Z"}
        with patch.object(receipt, "_ORIGINAL_AUTH_ROW_SHA", receipt.fresh.canonical_hash(event)), \
                patch.object(receipt, "_ORIGINAL_AUTH_IMPLEMENTATION", old_digest), \
                patch.object(receipt, "implementation", return_value=current_digest) as guarded, \
                patch.object(receipt, "scope", return_value=body["scope"]), \
                patch.object(receipt.subjects, "checked_native_event", return_value=(event, body)) as checked:
            def consume(live=False):
                return receipt.authorize(Path("synthetic-root"), db, failed, checked.return_value[0]["event_id"],
                                         {}, {}, "2026-11-01T00:00:02Z", live)
            with self.assertRaisesRegex(RuntimeError, "SYNTHETIC_AUTHORITY_JOIN"):
                consume()
            guarded.assert_called_once()
            self.assertEqual(db.execute.call_count, 1)
            self.assertEqual(event, original)
            db.execute.reset_mock()
            with self.assertRaisesRegex(ValueError, "ARTIFACT_AUTHORIZATION"):
                consume(live=True)
            changed = dict(event, run_id="SYNTHETIC-ALTERED")
            checked.return_value = (changed, body)
            with self.assertRaisesRegex(ValueError, "ORIGINAL_AUTHORIZATION_ROW"):
                consume()
            checked.return_value = (dict(event, event_id=event["event_id"] + 1), body)
            with self.assertRaisesRegex(ValueError, "ARTIFACT_AUTHORIZATION"):
                consume()
            checked.return_value = (event, body)
            guarded.side_effect = ValueError("SYNTHETIC_CURRENT_READER_REJECTED")
            with self.assertRaisesRegex(ValueError, "SYNTHETIC_CURRENT_READER_REJECTED"):
                consume()
            db.execute.assert_not_called()


    def test_self0_original_tuple_is_separate_from_current_registration_and_real_ledger(self):
        import p02_four_parent_runner_r12121 as runner
        names = (*runner.PINS, *runner.CONTROLLERS)
        old = {name: {"path": "tools/coordinator/" + name + ".py", "bytes": 1,
                      "sha256": hashlib.sha256(name.encode()).hexdigest()} for name in names}
        current = {name: dict(ref, bytes=2, sha256=hashlib.sha256((name + "-current").encode()).hexdigest())
                   for name, ref in old.items()}
        task, run = runner.pub.PUBLISH_TASK, "SYNTHETIC-REGISTRATION"
        recipe = {"kind": runner.pub.REGISTRATION_KIND, "module": runner.pub.MODULE,
                  "source": {"sha256": runner.pub.SOURCE},
                  "publisher": {"task_id": task, "run_id": run, "slot_event": 1,
                                "acked_at": "2026-11-01T00:00:00Z"}}
        body = runner._body(recipe, old, task, run)
        row = {"event_id": 70001, "event_type": "PROGRESS", "agent": "main", "build_id": "",
               "object_id": "", "task_id": task, "run_id": run, "ts": "2026-11-01T00:00:01Z",
               "payload": json.dumps(body)}
        anchors = {row["event_id"]: runner.fresh.canonical_hash(row)}
        kept = copy.deepcopy(row)
        with patch.object(runner, "_self0_api", return_value=runner) as guarded, \
                patch.object(runner, "implementation", return_value=current), \
                patch.object(runner, "_registration_rows", return_value=[row]) as rows, \
                patch.object(runner, "_first_request", return_value=70010), \
                patch.object(runner, "_ORIGINAL_REGISTRATION_ROWS", anchors), \
                patch.object(runner, "_ORIGINAL_IMPLEMENTATION_SHA", runner.fresh.canonical_hash(old)):
            ref, actual = runner._original_inputs(Path("synthetic-root"), object(), task, run)
            self.assertEqual(ref, {"event_id": row["event_id"], "row_sha256": anchors[row["event_id"]]})
            self.assertEqual(actual, recipe)
            self.assertEqual(row, kept)
            guarded.assert_called_once()
            with self.assertRaisesRegex(ValueError, "REGISTRATION_EVENT"):
                runner._current_inputs(Path("synthetic-root"), object(), task, run)
            rows.return_value = [dict(row, event_id=70002)]
            with self.assertRaisesRegex(ValueError, "REGISTRATION_EVENT"):
                runner._original_inputs(Path("synthetic-root"), object(), task, run)
            mixed = copy.deepcopy(body)
            mixed["implementation"][names[0]] = current[names[0]]
            altered = dict(row, payload=json.dumps(mixed))
            anchors[row["event_id"]] = runner.fresh.canonical_hash(altered)
            rows.return_value = [altered]
            with self.assertRaisesRegex(ValueError, "ORIGINAL_IMPLEMENTATION_VECTOR"):
                runner._original_inputs(Path("synthetic-root"), object(), task, run)
            modern = dict(row, event_id=70002, payload=json.dumps(runner._body(recipe, current, task, run)))
            rows.return_value = [modern]
            new_ref, new_recipe = runner._current_inputs(Path("synthetic-root"), object(), task, run)
            self.assertEqual(new_ref["row_sha256"], runner.fresh.canonical_hash(modern))
            self.assertEqual(new_recipe, recipe)
            guarded.side_effect = ValueError("SYNTHETIC_CURRENT_RUNNER_REJECTED")
            with self.assertRaisesRegex(ValueError, "SYNTHETIC_CURRENT_RUNNER_REJECTED"):
                runner._original_inputs(Path("synthetic-root"), object(), task, run)
        with tempfile.TemporaryDirectory(prefix="self0-ledger-refusal-") as folder:
            with closing(sqlite3.connect(":memory:")) as db:
                with self.assertRaisesRegex(ValueError, "WRONG_LEDGER"):
                    runner.input_material(Path(folder), db, task, run)



class StaticParentReaderOwnerTests(unittest.TestCase):
    def test_static_module_origins_aliases_and_assembly_owner_are_checked(self):
        import native_parent_catalog as parent
        import native_publication_state as state
        import scoped_leaf_producer_r12 as r12
        import scoped_native_execution as execution
        readers = {key: parent._current_parent_reader(key) for key in parent.CURRENT_PARENT_READERS}
        readers["four_parent_reader"] = parent.checked_union(four=True)
        readers["mathlib_import_reader"] = parent._mathlib_import_reader()
        for reader in readers.values():
            self.assertIs(sys.modules[reader.__name__], reader)
            self.assertEqual(Path(reader.__file__).resolve(), Path(reader.__spec__.origin).resolve())
        union = readers["union_reader"]
        original_assemble = union.assemble
        with tempfile.TemporaryDirectory(prefix="static-parent-view-") as folder:
            with parent.publication_read(Path(folder), integrated_inputs=True):
                self.assertIs(parent.checked_union(), union)
                self.assertIs(union.assemble, original_assemble)
                self.assertIs(state.union, union)
        self.assertIs(union.assemble, original_assemble)
        self.assertIs(execution._material_setup, r12._material_setup)
        cases = (
            ("union_reader", "direct"), ("degree_two_reader", "native"),
            ("marked_reader", "grants"), ("original_marked_reader", "publication_inputs"),
            ("library_reader", "union"),
        )
        for key, alias in cases:
            with self.subTest(reader=key, alias=alias), patch.object(readers[key], alias, object()):
                with self.assertRaisesRegex(ValueError, "CURRENT_PARENT_READER_OWNER"):
                    parent._current_parent_reader(key)
        with patch.object(readers["four_parent_reader"], "guard", object()):
            with self.assertRaisesRegex(ValueError, "CURRENT_PARENT_READER_OWNER"):
                parent.checked_union(four=True)
        with patch.object(state, "union", object()):
            with self.assertRaisesRegex(ValueError, "PUBLICATION_READER_OWNER"):
                parent.checked_union()
        with patch.dict(sys.modules, {union.__name__: object()}):
            with self.assertRaisesRegex(ValueError, "CURRENT_PARENT_READER_MODULE"):
                parent.checked_union()
        with patch.object(union, "__spec__", SimpleNamespace(origin="foreign-reader.py")):
            with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_ORIGIN"):
                parent.checked_union()

    def test_four_currentness_accepts_only_the_complete_original_or_current_pair(self):
        import native_parent_catalog as parent
        original = {"schema": parent.FOUR_SCHEMA, "union_reader": dict(parent.UNION_READER),
                    "four_parent_reader": dict(parent.FOUR_READER),
                    "mathematical_input": {"parents": ["a", "b", "c", "d"], "original_wait": "unchanged"}}
        kept = copy.deepcopy(original)
        current = dict(original, union_reader=dict(parent.CURRENT_PARENT_READERS["union_reader"]),
                       four_parent_reader=dict(parent.CURRENT_FOUR_READER))
        self.assertTrue(parent.recorded_inputs_current(original, current))
        self.assertTrue(parent.recorded_inputs_current(current, current))
        self.assertEqual(original, kept)
        for mixed in (dict(original, four_parent_reader=current["four_parent_reader"]),
                      dict(current, four_parent_reader=original["four_parent_reader"])):
            self.assertFalse(parent.recorded_inputs_current(mixed, current))
        for replacement in (dict(parent.FOUR_READER, sha256="0" * 64),
                            dict(parent.FOUR_READER, bytes=True)):
            self.assertFalse(parent.recorded_inputs_current(dict(original, four_parent_reader=replacement), current))
        altered = copy.deepcopy(current)
        altered["mathematical_input"]["parents"].reverse()
        self.assertFalse(parent.recorded_inputs_current(original, altered))

    def test_m1_material_current_producer_and_remainder_preserve_call_order(self):
        import native_parent_catalog as parent
        import scoped_leaf_producer_r12 as r12
        reader = parent._legacy_m1_reader()
        root, db, spec, b1, configs, tool = Path("synthetic-root"), object(), object(), {}, {}, {}
        signed = {"output": {"path": "original-output"}, "signed": "same"}
        material = (root, signed, "remaining original material")
        summary = {"authenticated": "current producer"}
        expected = {"original": "return record"}
        calls = []
        def before(*args):
            self.assertEqual(args, (root, db, spec, b1))
            calls.append("material")
            return material
        def qualify(*args):
            self.assertEqual(args, (root, reader.CHILD, {"build_id": reader.CHILD_BUILD, "output": signed["output"]}))
            calls.append("current producer")
            return {"summary": summary}
        def after(*args):
            self.assertEqual(args, (material, summary, configs, tool))
            calls.append("remainder")
            return expected
        with patch.object(parent, "_legacy_m1_reader", return_value=reader), \
                patch.object(reader, "parent_material", side_effect=before) as first, \
                patch.object(r12, "module_producer", side_effect=qualify) as producer, \
                patch.object(reader, "parent_input_from_material", side_effect=after) as last:
            self.assertIs(r12._legacy_m1_parent_input(root, db, spec, b1, configs, tool), expected)
            self.assertEqual(calls, ["material", "current producer", "remainder"])
            calls.clear()
            first.side_effect = ValueError("MATERIAL_REJECTED")
            with self.assertRaisesRegex(ValueError, "MATERIAL_REJECTED"):
                r12._legacy_m1_parent_input(root, db, spec, b1, configs, tool)
            self.assertEqual((producer.call_count, last.call_count), (1, 1))
            first.side_effect = before
            producer.side_effect = ValueError("PRODUCER_REJECTED")
            with self.assertRaisesRegex(ValueError, "PRODUCER_REJECTED"):
                r12._legacy_m1_parent_input(root, db, spec, b1, configs, tool)
            self.assertEqual(calls, ["material"])
            self.assertEqual(last.call_count, 1)

    def test_fixed_projection_uses_each_actual_map_owner_and_original_map_check(self):
        import native_parent_catalog as parent
        import scoped_leaf_producer_r12 as r12
        import scoped_native_execution as execution
        import native_artifact_map as maps
        reader = parent.fixed_reader()
        root = Path("synthetic-root")
        snapshot = {"path": "setup.json", "bytes": reader.PREPARED["bytes"], "sha256": reader.PREPARED["sha256"]}
        history = {"setup": {"path": "original-setup.json"}, "map": {"sha256": "original-full-map"}}
        sealed, graph = {"history": history}, {"modules": {}}
        target = "FinitePGroups/FrontierR4/PGroupOriginalFixedCosetObstruction.lean"
        for owner, context, entry, derived, mapper in (
                (maps, maps.R12, "_current_map_in_scope", "_derived", "artifact_map_digest"),
                (maps, maps.R126, "_current_map_in_scope", "_derived", "artifact_map_digest")):
            with self.subTest(owner=owner.__name__), ExitStack() as stack:
                stack.enter_context(patch.object(parent, "fixed_reader", return_value=reader))
                stack.enter_context(patch.object(owner, derived, return_value=object()))
                stack.enter_context(patch.object(reader, "bound", return_value=sealed))
                stack.enter_context(patch.object(reader, "graph", return_value=graph))
                stack.enter_context(patch.object(reader, "check_files"))
                held = stack.enter_context(patch.object(reader.leaf, "bound", return_value=b"original setup"))
                def stream(_context, _root, path, pinned, **options):
                    self.assertEqual(_root, root)
                    if "library_stream" in options:
                        self.assertEqual(options["reference"], history["setup"])
                        options["library_stream"].result = {"valid": "projection"}
                        return history["map"]
                    self.assertEqual(options["reference"], snapshot)
                    return {"valid": "projection"}
                mapped = stack.enter_context(patch.object(owner, mapper, side_effect=stream))
                for ref in (parent.FIXED_READER, parent.CURRENT_PARENT_READERS["library_reader"]):
                    inputs = {"library_reader": dict(ref)}
                    kept = copy.deepcopy(inputs)
                    a = getattr(owner, entry)(context, root, target, inputs, snapshot, Path("pinned"), initial=True)
                    b = getattr(owner, entry)(context, root, target, inputs, snapshot, Path("pinned"))
                    self.assertEqual(a, b)
                    self.assertEqual(inputs, kept)
                self.assertEqual((mapped.call_count, held.call_count), (4, 4))
                mapped.side_effect = lambda *a, **kw: {"sha256": "forged"}
                with self.assertRaisesRegex(ValueError, "HISTORICAL_FULL_MAP"):
                    getattr(owner, entry)(context, root, target, inputs, snapshot, Path("pinned"), initial=True)
                calls = mapped.call_count
                with self.assertRaisesRegex(ValueError, "SETUP_SNAPSHOT"):
                    getattr(owner, entry)(context, root, target, inputs, dict(snapshot, sha256="wrong"), Path("pinned"))
                self.assertEqual(mapped.call_count, calls)
                with self.assertRaisesRegex(ValueError, "LOCKED_LIBRARY_READER"):
                    getattr(owner, entry)(context, root, target, {"library_reader": {}}, snapshot, Path("pinned"))


    def test_material_setup_preserves_known_original_and_current_reader_references(self):
        import native_parent_catalog as parent
        import scoped_leaf_producer_r12 as r12
        cases = (
            ("original_marked_reader", "original_marked_reader", next(iter(parent.ORIGINAL_MARKED_TARGETS)), "original"),
            ("library_reader", "fixed_reader", "FinitePGroups/FrontierR4/PGroupOriginalFixedCosetObstruction.lean", "fixed"),
            ("marked_reader", "marked_reader", "FinitePGroups/FrontierR4/PGroupActualCyclicFactorRestriction.lean", "marked"),
            ("degree_two_reader", "degree_reader", "FinitePGroups/FrontierR4/PGroupRegularDegreeTwoBound.lean", "degree"),
        )
        for key, loader, target, route in cases:
            reader = getattr(parent, loader)()
            spec = (parent.LockedLibrarySubject("Synthetic.Fixed", "0" * 64, "synthetic-b1", (), 1)
                    if route == "fixed" else SimpleNamespace())
            with self.subTest(reader=key), ExitStack() as stack:
                stack.enter_context(patch.object(parent, loader, return_value=reader))
                stack.enter_context(patch.object(r12, "_derived", return_value=spec))
                stack.enter_context(patch.object(parent, "marked_subject", return_value=(route == "marked")))
                stack.enter_context(patch.object(parent, "degree_subject", return_value=(route == "degree")))
                bound = stack.enter_context(patch.object(reader, "bound", return_value={"checked": "sealed"}))
                if route == "fixed":
                    stack.enter_context(patch.object(reader, "graph", return_value={"checked": "graph"}))
                proof = reader.proof() if route in ("marked", "degree") else None
                order = []
                stack.enter_context(patch.object(parent, "checked_union", side_effect=lambda: order.append("union owner")))
                setup = stack.enter_context(patch.object(reader, "setup", side_effect=lambda *a: order.append("setup") or b"same setup"))
                for ref in (parent._parent_reader_versions()[key], parent.CURRENT_PARENT_READERS[key]):
                    inputs = {key: dict(ref), "schema": getattr(reader, "SCHEMA", "original"),
                              "b1": {}, "parent": {}, "derived_setup": dict(getattr(reader, "SETUP", {}))}
                    if route == "marked":
                        inputs["marked_library"] = proof
                    kept = copy.deepcopy(inputs)
                    self.assertEqual(r12._material_setup(Path("synthetic-root"), target, inputs), b"same setup")
                    self.assertEqual(order[-2:], ["union owner", "setup"])
                    self.assertEqual(inputs, kept)
                    if route == "original":
                        self.assertEqual(bound.call_args.args[-1], ref)
                calls = setup.call_count
                invalid = dict(inputs, **{key: {"path": "unknown", "bytes": 1, "sha256": "0" * 64}})
                with self.assertRaises(ValueError):
                    r12._material_setup(Path("synthetic-root"), target, invalid)
                self.assertEqual(setup.call_count, calls)

    def test_standalone_four_parent_map_uses_actual_r12_scope(self):
        import os
        from types import SimpleNamespace
        from contextvars import ContextVar
        from unittest.mock import Mock
        import p02_four_parent_runner_r12121 as runner
        import scoped_leaf_producer_r12 as r12
        import native_artifact_map as maps
        root = Path("synthetic-standalone")
        inputs = {"toolchain": {"tools": {"lean": {"path": str(root/"pinned/bin/lean.exe")}}}}
        snapshot = {"path": "synthetic-setup.json"}
        marker = {"sha256": "standalone-fixture"}
        watch = SimpleNamespace(check=Mock())
        before = maps.R12.budget.get()
        def dispatch(*args, **kwargs):
            self.assertIs(maps.R12.budget.get(), watch.check)
            self.assertEqual(kwargs, {"initial": True, "phase": "prepare"})
            return marker
        token = maps.R126.reader.set(object())
        try:
            with patch.dict(os.environ, {"FPG_PAID_INPUT_CHANNEL_R122": "", "FPG_PAID_INPUT_CHANNEL_R126": ""}), \
                    patch.object(runner.pub.scheduling, "_MemoryWatch", return_value=watch) as made, \
                    patch.object(r12, "_current_map", side_effect=dispatch) as called:
                self.assertIs(runner._map(root, inputs, snapshot, "prepare"), marker)
                self.assertEqual(called.call_count, 1)
                self.assertIs(maps.R12.budget.get(), before)
                held = maps.R12.reader.set(object())
                try:
                    with self.assertRaisesRegex(ValueError, "STANDALONE_NATIVE_INPUTS"):
                        runner._map(root, inputs, snapshot, "prepare")
                finally:
                    maps.R12.reader.reset(held)
                self.assertEqual(made.call_count, 1)
                with patch.object(r12, "_paid_independent_budget", ContextVar("foreign-budget", default=None)):
                    with self.assertRaisesRegex(ValueError, "STANDALONE_MAP_CONTEXT_SPLIT"):
                        runner._map(root, inputs, snapshot, "prepare")
                self.assertEqual(called.call_count, 1)
        finally:
            maps.R126.reader.reset(token)
        self.assertIs(maps.R12.budget.get(), before)


if __name__ == '__main__':
    unittest.main()
