"""Private original-handle lifetime tests; no native Lean run or proof credit.

Windows cases use actual CreateFile/DuplicateHandle sharing and full native SHA.
Only the installed-source-origin check is redirected to this private fixture;
no filesystem identity, sharing, content, close or retention check is disabled.
"""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import copy
import os
from pathlib import Path
import pickle
import sqlite3
import threading
import unittest
from unittest.mock import patch

import build_evidence_io as evidence_io
import build_input_guards as guards
import build_input_manifest as inputs
import metadata_observer_inputs as capsule
import owned_job_production_protocol as protocol
import planning_input_paths as planning
from test_metadata_observer_inputs import ObserverFixture
from test_recompile_publication import FreshFiles


class NativePlanningScopeTests(ObserverFixture):
    def _native_arguments(self):
        return dict(binding_value=self.binding, build_kind='LEAN_FILE',
                    target=self.source_ref['path'], source_fingerprint=self.source_ref['sha256'],
                    environment={})

    def test_private_native_plan_derives_exact_public_selection_without_qualifying_content(self):
        expected = self.plan()
        with capsule._native_plan(self.root, **self._native_arguments()) as (selected, scope):
            self.assertEqual(selected, expected)
            self.assertIs(planning._current(), scope)
            self.assertFalse(scope.closed)
            for name in ('compilation_closure_qualified', 'mathematical_acceptance', 'parent_l2_qualified'):
                self.assertIs(selected[name], False)
        self.assertTrue(scope.closed)
        self.assertEqual(scope.held, {})
        self.assertIsNone(planning._current())
        for operation in (scope._native_objects, lambda: scope._native_file(self.root / self.source_ref['path'])):
            with self.assertRaisesRegex(ValueError, 'PRIVATE_LIVE_CALL_REQUIRED'):
                operation()

    def test_normal_public_plan_still_closes_and_exceptions_cannot_leave_borrowable_objects(self):
        scopes = []
        original = planning._planning_scope

        @contextmanager
        def watched():
            with original() as scope:
                scopes.append(scope)
                yield scope

        with patch.object(planning, '_planning_scope', watched):
            self.plan()
            self.assertTrue(scopes and all(scope.closed for scope in scopes))
            with self.assertRaisesRegex(RuntimeError, 'caller failure'):
                with capsule._native_plan(self.root, **self._native_arguments()):
                    raise RuntimeError('caller failure')
            wrong = self._native_arguments()
            wrong['source_fingerprint'] = '0' * 64
            with self.assertRaises(ValueError):
                with capsule._native_plan(self.root, **wrong):
                    self.fail('changed original source fingerprint reached a native interval')
        self.assertTrue(all(scope.closed and not scope.held for scope in scopes))
        self.assertIsNone(planning._current())

    def test_borrowing_requires_original_thread_and_current_context_even_while_scope_is_live(self):
        errors = []
        with capsule._native_plan(self.root, **self._native_arguments()) as (_selected, scope):
            def other_thread():
                token = planning._ACTIVE.set(scope)
                try:
                    scope._native_objects()
                except ValueError as exc:
                    errors.append(str(exc))
                finally:
                    planning._ACTIVE.reset(token)
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join()
            self.assertEqual(len(errors), 1)
            self.assertIn('PRIVATE_LIVE_CALL_REQUIRED', errors[0])
            with planning._planning_scope():
                with self.assertRaisesRegex(ValueError, 'PRIVATE_LIVE_CALL_REQUIRED'):
                    scope._native_objects()


@unittest.skipUnless(os.name == 'nt', 'actual Windows no-write/no-delete and DuplicateHandle required')
class WindowsNativePlanningAdoptionTests(ObserverFixture):
    def setUp(self):
        super().setUp()
        self.job = {'build_id': 'B-private-handle-adoption', 'build_kind': 'LEAN_FILE',
                    'validated_target': self.source_ref['path'], 'source_fingerprint': self.source_ref['sha256'],
                    'task_id': self.observe_id}
        self.references = [self.source_ref, *(self.binding[key] for key in capsule.REFERENCE_FIELDS)]
        gate = patch.object(guards, '_guard_protocol', return_value=(evidence_io, protocol))
        gate.start()
        self.addCleanup(gate.stop)

    def guard(self, retained=None):
        return guards._owned_lean_input_guard(self.root, self.references, header_data=self.binding,
                                             environment={}, job=self.job, retained=retained)

    @contextmanager
    def actual_native_calls(self):
        events = {'opens': [], 'closes': Counter(), 'hashes': [], 'final_failure': None}
        original_init = guards.native_files.WindowsFile.__init__
        original_hash = guards.native_files.full_hash

        class API:
            def __init__(self, actual):
                self.actual = actual
            def __getattr__(self, name):
                return getattr(self.actual, name)
            def CloseHandle(self, handle):
                events['closes'][handle] += 1
                return self.actual.CloseHandle(handle)

        def initialize(native):
            original_init(native)
            original_open, original_verify = native.open, native.verify_path
            native.api = API(native.api)
            def opened(name, access, sharing, *args):
                handle = original_open(name, access, sharing, *args)
                events['opens'].append((handle, Path(name), access, sharing))
                return handle
            def verified(handle, path, **kwargs):
                result = original_verify(handle, path, **kwargs)
                if events['final_failure'] == path:
                    events['final_failure'] = None
                    raise RuntimeError('injected final identity observation error')
                return result
            native.open, native.verify_path = opened, verified

        def hashed(stream, size):
            digest = original_hash(stream, size)
            events['hashes'].append((size, digest))
            return digest

        with patch.object(guards.native_files.WindowsFile, '__init__', initialize), \
             patch.object(guards.native_files, 'full_hash', hashed):
            yield events

    def test_each_selected_original_is_opened_once_and_still_fully_hashed_then_closed_once(self):
        retained = []
        control = self.root / 'mutable-control-note.json'
        control.write_bytes(b'original control value')
        with self.actual_native_calls() as actual:
            with self.guard(retained) as selected:
                self.assertIsNone(planning._current())
                original_handles = {item[0] for item in retained[0].handles}
                self.assertEqual(len(original_handles), len(retained[0].handles))
                opened_files = Counter(path for _handle, path, access, _sharing in actual['opens']
                                       if access == 0x80000000)
                for path in selected['paths']:
                    self.assertEqual(opened_files[path], 1, str(path))
                refs = {path: ref for path, ref in zip(selected['paths'], selected['files'], strict=True)}
                refs.update({self.root / ref['path']: ref for ref in self.references})
                self.assertEqual(Counter(actual['hashes']),
                                 Counter((ref['bytes'], ref['sha256']) for ref in refs.values()))
                self.assertTrue(all(actual['closes'][handle] == 0 for handle in original_handles))
                self.assertEqual(inputs.read_file(control, retain=True)[0], b'original control value')
                control.write_bytes(b'later control value')
                self.assertNotIn(control, {path for _handle, path, _directory in retained[0].handles})
            self.assertTrue(all(actual['closes'][handle] == 1 for handle in original_handles))
            self.assertFalse(retained[0].active)
        self.assertIsNone(planning._current())

    def test_real_duplicates_keep_objects_locked_through_private_main_commit_and_close_once(self):
        retained = []
        continuation = None
        source = self.root / self.source_ref['path']
        with self.actual_native_calls() as actual:
            try:
                with self.guard(retained) as selected:
                    original_handles = {handle for handle, _path, _directory in retained[0].handles}
                    continuation = retained[0].duplicate()
                    copied_handles = {handle for handle, _path, _directory in continuation.handles}
                    self.assertTrue(original_handles.isdisjoint(copied_handles))
                    self.assertEqual(len(original_handles), len(copied_handles))
                self.assertTrue(all(actual['closes'][handle] == 1 for handle in original_handles))
                self.assertTrue(all(actual['closes'][handle] == 0 for handle in copied_handles))
                conn = sqlite3.connect(':memory:')
                try:
                    conn.execute('CREATE TABLE settlement(value)')
                    conn.execute('BEGIN')
                    self.assertIs(continuation.claim(self.root, self.job, self.references, None, self.binding), selected)
                    with self.assertRaisesRegex(guards.PolicyError, 'TERMINAL_INPUT_RETENTION_ALREADY_CLAIMED'):
                        continuation.claim(self.root, self.job, self.references, None, self.binding)
                    with self.assertRaises(OSError):
                        source.write_bytes(b'forbidden before commit')
                    conn.execute('INSERT INTO settlement VALUES(?)', ('original handles still held',))
                    conn.execute('COMMIT')
                    self.assertEqual(conn.execute('SELECT value FROM settlement').fetchone()[0],
                                     'original handles still held')
                    with self.assertRaises(OSError):
                        source.write_bytes(b'forbidden until original scope closes')
                    self.assertTrue(all(actual['closes'][handle] == 0 for handle in copied_handles))
                finally:
                    conn.close()
                continuation.close()
                continuation.close()
                self.assertTrue(all(actual['closes'][handle] == 1 for handle in copied_handles))
                source.write_bytes(source.read_bytes())
            finally:
                if continuation is not None:
                    continuation.close()

    def test_changed_same_size_bytes_cannot_be_authorized_by_the_planning_cache(self):
        target = self.files.pinned / 'lib/lean/Lean/Unrelated.olean.private'
        old, info = target.read_bytes(), target.stat()
        changed = bytes([old[0] ^ 1]) + old[1:]
        target.write_bytes(changed)
        os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
        with self.actual_native_calls() as actual:
            with self.assertRaisesRegex(ValueError, 'V3_GUARDED_INPUT_CHANGED'):
                with self.guard():
                    self.fail('different complete bytes reached a native interval')
            opened = {handle for handle, _path, _access, _sharing in actual['opens']}
            self.assertTrue(opened)
            self.assertTrue(all(actual['closes'][handle] == 1 for handle in opened))
        self.assertIsNone(planning._current())

    def test_final_identity_error_releases_every_owned_original_without_double_close(self):
        with self.actual_native_calls() as actual:
            with self.assertRaisesRegex(RuntimeError, 'injected final identity observation error'):
                with self.guard() as selected:
                    actual['final_failure'] = selected['paths'][-1]
            opened = {handle for handle, _path, _access, _sharing in actual['opens']}
            self.assertTrue(all(actual['closes'][handle] == 1 for handle in opened))
        self.assertIsNone(planning._current())

    def test_native_interval_exposes_no_planning_cache_and_rejects_other_job_or_serialization(self):
        retained = []
        with self.guard(retained):
            original = retained[0]
            with self.assertRaisesRegex(TypeError, 'RETAINED_INPUTS_HAVE_NO_SERIALIZED_AUTHORITY'):
                pickle.dumps(original)
            wrong_job = {**self.job, 'build_id': 'B-unrelated-original-interval'}
            wrong_refs = copy.deepcopy(self.references)
            wrong_refs[0]['sha256'] = '0' * 64
            for job, refs in ((wrong_job, self.references), (self.job, wrong_refs)):
                with self.subTest(job=job['build_id']), \
                     self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
                    original.require_current(self.root, job, refs, None, self.binding)
            self.assertIsNone(planning._current())
        with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
            original.require_current(self.root, self.job, self.references, None, self.binding)
        self.assertIsNone(planning._current())

    def test_private_interval_restores_context_after_error_and_rechecks_owner_on_exit(self):
        with capsule._native_plan(self.root, binding_value=self.binding,
                                  **self.arguments, environment={}) as (_selected, scope):
            with self.assertRaisesRegex(RuntimeError, 'native failure'):
                with scope._native_interval():
                    self.assertIsNone(planning._current())
                    raise RuntimeError('native failure')
            self.assertIs(planning._current(), scope)
            changed_pid = patch.object(planning.os, 'getpid', return_value=os.getpid() + 1)
            try:
                with self.assertRaisesRegex(ValueError, 'PRIVATE_NATIVE_INTERVAL_OWNER_CHANGED'):
                    with scope._native_interval():
                        changed_pid.start()
            finally:
                changed_pid.stop()
            self.assertIs(planning._current(), scope)
            self.assertFalse(scope.closed)
        self.assertTrue(scope.closed)
        self.assertIsNone(planning._current())




class LeafNativePlanningScopeTests(FreshFiles):
    def test_leaf_native_scope_preserves_exact_public_selection_and_closes_after_use(self):
        expected = inputs.plan(self.root, **self.arguments)
        with inputs._native_plan(self.root, **self.arguments) as (selected, scope):
            self.assertEqual(selected, expected)
            self.assertIs(planning._current(), scope)
            self.assertFalse(scope.closed)
            self.assertNotIn('mathematical_acceptance', selected)
        self.assertTrue(scope.closed)
        self.assertFalse(scope.held)
        self.assertIsNone(planning._current())
        with self.assertRaisesRegex(ValueError, 'PRIVATE_LIVE_CALL_REQUIRED'):
            scope._native_objects()

    def test_each_leaf_call_rederives_source_graph_and_cannot_reuse_previous_scope(self):
        scopes = []
        original = planning._planning_scope
        @contextmanager
        def watched():
            with original() as scope:
                scopes.append(scope)
                yield scope
        with patch.object(planning, '_planning_scope', watched), \
             patch.object(inputs, 'plan', wraps=inputs.plan) as derive:
            with inputs._native_plan(self.root, **self.arguments):
                pass
            path = self.root / 'FinitePGroups/Parent.lean'
            old, info = path.read_bytes(), path.stat()
            path.write_bytes(old.replace(b'Basic', b'Basix'))
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            with self.assertRaisesRegex(ValueError, 'BASIS_SOURCE_CHANGED:FinitePGroups.Parent'):
                with inputs._native_plan(self.root, **self.arguments):
                    self.fail('previous call hid the changed real source')
        self.assertEqual(derive.call_count, 2)
        self.assertEqual(len(scopes), 2)
        self.assertIsNot(scopes[0], scopes[1])
        self.assertTrue(all(scope.closed and not scope.held for scope in scopes))
        self.assertIsNone(planning._current())

    def test_leaf_plan_rejects_incomplete_manifest_and_caller_failure_closes_scope(self):
        with self.assertRaisesRegex(RuntimeError, 'caller failure'):
            with inputs._native_plan(self.root, **self.arguments) as (_selected, scope):
                raise RuntimeError('caller failure')
        self.assertTrue(scope.closed)
        self.assertIsNone(planning._current())
        manifest = inputs.strict_json(inputs.read_bound(self.root, self.arguments['manifest_reference']))
        manifest['files'] = manifest['files'][:-1]
        self.files.replace_document(self.arguments, 'manifest_reference', manifest)
        with self.assertRaisesRegex(ValueError, 'MANIFEST_INCOMPLETE_OR_CHANGED'):
            with inputs._native_plan(self.root, **self.arguments):
                self.fail('omitted selected input reached the guard')
        self.assertIsNone(planning._current())
        self.files.source.write_bytes(self.files.source.read_bytes())


@unittest.skipUnless(os.name == 'nt', 'actual Windows leaf input sharing and DuplicateHandle required')
class WindowsLeafPlanningAdoptionTests(FreshFiles):
    actual_native_calls = WindowsNativePlanningAdoptionTests.actual_native_calls
    test_each_selected_original_is_opened_once_and_still_fully_hashed_then_closed_once = \
        WindowsNativePlanningAdoptionTests.test_each_selected_original_is_opened_once_and_still_fully_hashed_then_closed_once
    test_final_identity_error_releases_every_owned_original_without_double_close = \
        WindowsNativePlanningAdoptionTests.test_final_identity_error_releases_every_owned_original_without_double_close

    def setUp(self):
        super().setUp()
        self.source_ref = self.profile['source']
        self.references = [self.source_ref, *(self.binding[key] for key in ('manifest', 'basis', 'setup')),
                           *inputs.publication_references(self.binding)]
        origin = patch.object(guards, '_guard_protocol', return_value=(evidence_io, protocol))
        origin.start()
        self.addCleanup(origin.stop)
        authority = patch.object(guards, '_owned_lean_basis_authority', return_value=self.arguments['authority'])
        authority.start()
        self.addCleanup(authority.stop)

    def guard(self, retained=None):
        return guards._owned_lean_input_guard(self.root, self.references, certification=self.binding,
                                             environment={}, job=self.job, retained=retained)

    def test_leaf_duplicates_retain_source_and_canonical_through_actual_private_commit(self):
        retained, continuation = [], None
        source = self.root / self.source_ref['path']
        canonical = self.root / self.binding['publication_policy']['outputs']['olean']['path']
        with self.actual_native_calls() as actual:
            try:
                with self.guard(retained) as selected:
                    originals = {handle for handle, _path, _directory in retained[0].handles}
                    continuation = retained[0].duplicate()
                    copies = {handle for handle, _path, _directory in continuation.handles}
                    self.assertEqual(len(originals), len(copies))
                    self.assertTrue(originals.isdisjoint(copies))
                    self.assertIsNone(planning._current())
                self.assertTrue(all(actual['closes'][handle] == 1 for handle in originals))
                self.assertTrue(all(actual['closes'][handle] == 0 for handle in copies))
                conn = sqlite3.connect(':memory:')
                try:
                    conn.execute('CREATE TABLE settlement(value)')
                    conn.execute('BEGIN')
                    self.assertIs(continuation.claim(self.root, self.job, self.references, self.binding), selected)
                    for path in (source, canonical):
                        with self.subTest(path=path), self.assertRaises(OSError):
                            path.write_bytes(b'forbidden before COMMIT')
                    conn.execute("INSERT INTO settlement VALUES('real handles retained')")
                    conn.execute('COMMIT')
                    for path in (source, canonical):
                        with self.subTest(path=path), self.assertRaises(OSError):
                            path.rename(path.with_name(path.name + '.forbidden'))
                finally:
                    conn.close()
                continuation.close()
                continuation.close()
                self.assertTrue(all(actual['closes'][handle] == 1 for handle in copies))
                source.write_bytes(source.read_bytes())
                canonical.write_bytes(canonical.read_bytes())
            finally:
                if continuation is not None:
                    continuation.close()
        self.assertIsNone(planning._current())

    def test_next_independent_leaf_guard_rehashes_changed_same_size_parent_with_old_mtime(self):
        path = Path(self.files.groups('FinitePGroups.Parent')[0][0])
        with self.actual_native_calls() as actual, \
             patch.object(inputs, 'plan', wraps=inputs.plan) as plan:
            with self.guard():
                pass
            self.assertIsNone(planning._current())
            old, info = path.read_bytes(), path.stat()
            changed = bytes([old[0] ^ 1]) + old[1:]
            path.write_bytes(changed)
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            with self.assertRaisesRegex(ValueError, 'V3_GUARDED_INPUT_CHANGED'):
                with self.guard():
                    self.fail('first guard hid the changed second invocation bytes')
            self.assertEqual(plan.call_count, 2)
            self.assertIn((len(old), inputs.hashlib.sha256(old).hexdigest()), actual['hashes'])
            self.assertIn((len(changed), inputs.hashlib.sha256(changed).hexdigest()), actual['hashes'])
            # Windows may recycle integer handle values between independent
            # calls. Compare total opens/closes, not identity across lifetimes.
            opens = Counter(handle for handle, _path, _access, _sharing in actual['opens'])
            self.assertEqual(actual['closes'], opens)
        self.assertIsNone(planning._current())

    def test_leaf_foreign_job_or_serialized_retention_cannot_create_authority(self):
        retained = []
        with self.guard(retained):
            original = retained[0]
            with self.assertRaisesRegex(TypeError, 'RETAINED_INPUTS_HAVE_NO_SERIALIZED_AUTHORITY'):
                pickle.dumps(original)
            wrong_job = {**self.job, 'build_id': 'B-unrelated-native-job'}
            wrong_refs = copy.deepcopy(self.references)
            wrong_refs[0]['sha256'] = '0' * 64
            for job, refs in ((wrong_job, self.references), (self.job, wrong_refs)):
                with self.subTest(job=job['build_id']), \
                     self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
                    original.require_current(self.root, job, refs, self.binding)
        with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
            original.require_current(self.root, self.job, self.references, self.binding)
        self.assertIsNone(planning._current())

    def test_leaf_scope_cannot_be_borrowed_by_another_thread_or_during_native_interval(self):
        errors = []
        with inputs._native_plan(self.root, **self.arguments) as (_selected, scope):
            def other_thread():
                token = planning._ACTIVE.set(scope)
                try:
                    scope._native_file(self.files.source)
                except ValueError as exc:
                    errors.append(str(exc))
                finally:
                    planning._ACTIVE.reset(token)
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join()
            self.assertEqual(len(errors), 1)
            self.assertIn('PRIVATE_LIVE_CALL_REQUIRED', errors[0])
            with scope._native_interval():
                self.assertIsNone(planning._current())
                with self.assertRaisesRegex(ValueError, 'PRIVATE_LIVE_CALL_REQUIRED'):
                    scope._native_objects()
            self.assertIs(planning._current(), scope)
        self.assertTrue(scope.closed)
        self.assertIsNone(planning._current())


if __name__ == '__main__':
    unittest.main()
