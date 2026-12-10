"""Private recipe lifetime regressions, not native Lean or mathematical credit.

Portable cases use actual private source/tool files and actual file descriptors,
but intentionally do not claim Windows no-share-write custody. Windows cases
use the production CreateFile/USN/SHA/DuplicateHandle guard; only the installed
source locator is redirected to the private fixture. No shared DB is opened.
"""
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack, closing
import copy
import os
from pathlib import Path
import pickle
import sqlite3
import stat
import threading
import unittest
from unittest.mock import patch

import artifact_header_inputs as headers
import build_evidence_io as evidence_io
import build_input_guards as guards
import build_input_manifest as inputs
import metadata_observer_inputs as capsule
import owned_job_production_protocol as protocol
import planning_input_paths as planning
from test_metadata_observer_inputs import ObserverFixture
import test_native_planning_handle_adoption as existing_adoption


def job_for(selection):
    return {'build_id': 'B-live-recipe-fixture', 'build_kind': 'LEAN_FILE',
            'validated_target': selection['source']['path'],
            'source_fingerprint': selection['source']['sha256'], 'task_id': 'TASK-private-recipe'}


def read_selected(selection):
    seen = {}
    for path, ref in zip(selection['paths'], selection['files'], strict=True):
        observed = inputs.read_file(path)[1]
        if observed != {key: ref[key] for key in ('bytes', 'sha256')}:
            raise AssertionError('private fixture source differs before the tested helper')
        seen[path] = observed
    return seen


class GuardedRecipeTests(ObserverFixture):
    def setUp(self):
        super().setUp()
        self.selected = self.plan()
        self.job = job_for(self.selected)
        self.seen = read_selected(self.selected)
        self.api = guards._owned_lean_data_api(self.binding)

    def values(self, selected=None, seen=None):
        return guards._owned_lean_guarded_reader_values(self.root, self.job,
            self.selected if selected is None else selected, self.seen if seen is None else seen, self.api)

    def test_exact_recipe_and_summary_need_no_second_path_resolution(self):
        expected = self.api.execution_recipe(self.root, self.selected, build_id=self.job['build_id'])
        summary = self.api._observation_summary(self.root, self.selected, recipe=expected)
        with patch.object(inputs, 'resolve_file', side_effect=AssertionError('duplicate selected path resolution')):
            actual = self.values()
        self.assertEqual(actual, {'recipe': expected, 'observation': summary})
        for key in ('native_input_interval_qualified', 'parent_l2_qualified', 'mathematical_acceptance'):
            self.assertIs(actual['observation'][key], False)
        self.assertIs(actual['observation']['reader_tcb_observation']['native_input_interval_qualified'], False)

    def test_every_reader_reference_must_belong_to_the_actually_hashed_set(self):
        cases = []
        changed = copy.deepcopy(self.selected)
        changed['reader_files'].append(copy.deepcopy(changed['reader_files'][0]))
        cases.append((changed, self.seen, 'V3_GUARDED_READER_SUBSET'))
        changed = copy.deepcopy(self.selected)
        changed['reader_files'][0] = {**changed['reader_files'][0], 'sha256': 'f' * 64}
        cases.append((changed, self.seen, 'V3_GUARDED_READER_SUBSET'))
        changed_seen = dict(self.seen)
        changed_seen.pop(self.selected['paths'][0])
        cases.append((self.selected, changed_seen, 'V3_GUARDED_READER_FILE'))
        changed = copy.deepcopy(self.selected)
        changed['paths'] = changed['paths'][::-1]
        cases.append((changed, self.seen, 'V3_GUARDED_READER_FILE'))
        for selected, seen, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.values(selected, seen)

    def test_executable_and_pin_hashes_are_still_read_and_compared(self):
        expected = self.values()['recipe']['toolchain']
        for ref in [expected['pin'], *expected['tools'].values()]:
            path = Path(ref['path'])
            if not path.is_absolute():
                path = self.root / path
            raw = path.read_bytes()
            try:
                path.write_bytes(raw + b'changed')
                with self.subTest(path=str(path)), self.assertRaises(ValueError):
                    self.values()
            finally:
                path.write_bytes(raw)

    def test_public_recipe_and_standalone_current_validator_remain_strict(self):
        expected = self.api.execution_recipe(self.root, self.selected, build_id=self.job['build_id'])
        changed = copy.deepcopy(expected)
        changed['actual_command'].append('--run')
        with self.assertRaisesRegex(ValueError, 'CURRENT_RECIPE_CHANGED'):
            self.api._observation_summary(self.root, self.selected, recipe=changed)
        with patch.object(inputs, 'resolve_file', wraps=inputs.resolve_file) as resolved:
            self.api.execution_recipe(self.root, self.selected, build_id=self.job['build_id'])
        self.assertEqual(resolved.call_count, len(self.selected['reader_files']))
        with self.assertRaises(TypeError):
            self.api.execution_recipe(self.root, self.selected, build_id=self.job['build_id'], already_validated=True)

    def test_all_five_typed_summaries_keep_existing_recipe_bytes_and_unpaid_fields(self):
        from test_artifact_header_inputs import HeaderDataTests
        from test_certification_negative_inputs import NegativeFixture
        from test_ancestor_task_inputs import AncestorFixture
        from test_ancestor_companion_roots import CompanionRootTests
        fixtures = [HeaderDataTests(), NegativeFixture(), AncestorFixture(), CompanionRootTests()]
        for fixture in fixtures:
            fixture.setUp()
            try:
                if type(fixture) is CompanionRootTests:
                    _answer, package, _card = fixture.prepared()
                    selected = capsule.plan(fixture.root, binding_value=package['binding'], build_kind='LEAN_FILE',
                        target=package['source']['path'], source_fingerprint=package['source']['sha256'], environment={})
                elif type(fixture) is AncestorFixture:
                    selected = fixture.aplan()
                else:
                    selected = fixture.plan()
                api = guards._owned_lean_data_api(selected['binding'])
                job = job_for(selected)
                expected = api.execution_recipe(fixture.root, selected, build_id=job['build_id'])
                summary = api._observation_summary(fixture.root, selected, recipe=expected)
                actual = guards._owned_lean_guarded_reader_values(fixture.root, job, selected,
                                                                 read_selected(selected), api)
                with self.subTest(schema=selected['binding']['schema']):
                    self.assertEqual(inputs.canonical(actual), inputs.canonical({'recipe': expected, 'observation': summary}))
                    self.assertIs(summary['native_input_interval_qualified'], False)
                    self.assertIs(summary['mathematical_acceptance'], False)
            finally:
                fixture.doCleanups()

    def test_hash_mismatch_negative_fixture_still_has_no_native_recipe(self):
        from test_certification_negative_inputs import NegativeFixture
        import negative_source_inputs as negative
        fixture = NegativeFixture()
        fixture.setUp()
        try:
            selected = fixture.plan()
            selected['purpose'] = 'HASH_MISMATCH'
            with self.assertRaisesRegex(ValueError, 'HASH_FIXTURE_HAS_NO_NATIVE_EXECUTION'):
                guards._owned_lean_guarded_reader_values(fixture.root, job_for(selected), selected,
                                                        read_selected(selected), negative)
        finally:
            fixture.doCleanups()


class DescriptorNative:
    """Real descriptor identity seam, not Windows sharing or NTFS evidence."""
    def __init__(self):
        self.api = self
        self.opened = set()
        self.closed = Counter()
        self.infos = []

    def open_file(self, path):
        handle = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0))
        self.opened.add(handle)
        return handle

    def duplicate(self, _native, handle):
        copied = os.dup(handle)
        self.opened.add(copied)
        return copied

    def info(self, handle, kind, size):
        details = os.fstat(handle)
        self.infos.append((handle, kind))
        if (kind, size) == (18, 24):
            return details.st_dev.to_bytes(8, 'little') + details.st_ino.to_bytes(16, 'little')
        if (kind, size) == (9, 8):
            return (0x10 if stat.S_ISDIR(details.st_mode) else 0).to_bytes(4, 'little') + bytes(4)
        raise AssertionError((kind, size))

    def verify_path(self, handle, path, *, directory=False):
        if not os.path.samefile(handle, path) or stat.S_ISDIR(os.fstat(handle).st_mode) != directory:
            raise ValueError('private descriptor identity changed')

    def CloseHandle(self, handle):
        self.closed[handle] += 1
        try:
            os.close(handle)
        finally:
            self.opened.discard(handle)
        return True

    def close_all(self):
        for handle in tuple(self.opened):
            try:
                self.CloseHandle(handle)
            except OSError:
                pass


class LiveReaderCapabilityTests(ObserverFixture):
    def setUp(self):
        super().setUp()
        self.selected = self.plan()
        self.job = job_for(self.selected)
        self.references = [self.source_ref, *(self.binding[k] for k in capsule.REFERENCE_FIELDS)]
        self.native = DescriptorNative()
        self.addCleanup(self.native.close_all)
        handles = [(self.native.open_file(path), path, False) for path in self.selected['paths']]
        self.values = guards._owned_lean_guarded_reader_values(self.root, self.job, self.selected,
            read_selected(self.selected), guards._owned_lean_data_api(self.binding))
        # Explicit constructor seam only for portable lifetime checks. Actual
        # Windows tests below obtain every capability from the real guard.
        self.cap = guards._OwnedLeanRetainedInputs(self.root, self.job, self.references, None,
            self.selected, self.native, handles, header_data=self.binding, reader_values=self.values,
            _origin=guards._RETENTION_ORIGIN)
        self.addCleanup(self.cap.close)

    def recipe(self, cap=None, selection=None):
        return (cap or self.cap).reader_recipe(self.root, self.job, self.references, self.binding,
            self.selected if selection is None else selection)

    def test_each_read_checks_actual_object_ids_and_returns_an_independent_copy(self):
        self.native.infos.clear()
        first = self.recipe()
        self.assertEqual(sum(kind == 18 for _handle, kind in self.native.infos), len(self.cap.handles))
        first['actual_command'].append('--unapproved')
        self.assertEqual(self.recipe(), self.values['recipe'])
        with self.assertRaisesRegex(guards.PolicyError, 'LIVE_READER_RECIPE_CHANGED'):
            self.cap.reader_observation(self.root, self.job, self.references, self.binding, self.selected, first)
        summary = self.cap.reader_observation(self.root, self.job, self.references, self.binding,
                                             self.selected, self.recipe())
        summary['reader_tcb_observation']['native_input_interval_qualified'] = True
        self.assertFalse(self.cap.reader_observation(self.root, self.job, self.references, self.binding,
            self.selected, self.recipe())['reader_tcb_observation']['native_input_interval_qualified'])

    def test_nested_selection_mutation_and_an_equal_foreign_selection_are_rejected(self):
        with self.assertRaisesRegex(guards.PolicyError, 'ORIGINAL_READER_SELECTION_REQUIRED'):
            self.recipe(selection=copy.deepcopy(self.selected))
        for key in ('source', 'binding'):
            original = copy.deepcopy(self.selected[key])
            try:
                self.selected[key]['unapproved'] = True
                with self.subTest(key=key), self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
                    self.recipe()
            finally:
                self.selected[key] = original
        raw = self.cap._reader_values
        self.cap._reader_values = inputs.canonical({'recipe': {'forged': True}})
        with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
            self.recipe()
        self.cap._reader_values = raw

    def test_wrong_pid_thread_job_or_root_cannot_borrow_or_close_live_custody(self):
        with patch.object(guards.os, 'getpid', return_value=self.cap._owner[0] + 1):
            with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
                self.recipe()
        failures = []
        def foreign():
            for method in (self.recipe, self.cap.close):
                try:
                    method()
                except guards.PolicyError as exc:
                    failures.append(str(exc))
        thread = threading.Thread(target=foreign)
        thread.start(); thread.join()
        self.assertEqual(len(failures), 2)
        for root, job in ((self.root.parent, self.job), (self.root, {**self.job, 'build_id': 'B-another'})):
            with self.subTest(root=root, job=job), self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
                self.cap.reader_recipe(root, job, self.references, self.binding, self.selected)
        self.assertEqual(self.recipe(), self.values['recipe'])

    def test_closed_or_reused_real_descriptor_cannot_pay_an_interval(self):
        handle, path, _directory = self.cap.handles[0]
        os.close(handle)
        with self.assertRaises(OSError):
            self.recipe()
        replacement = self.root / 'different-object.txt'
        replacement.write_bytes(b'different file object')
        opened = self.native.open_file(replacement)
        if opened != handle:
            os.dup2(opened, handle)
            self.native.opened.add(handle)
        with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_OBJECT_CHANGED'):
            self.recipe()

    def test_close_prevents_resurrection_or_serialization_and_unminted_objects_are_refused(self):
        with self.assertRaisesRegex(TypeError, 'NO_SERIALIZED_AUTHORITY'):
            pickle.dumps(self.cap)
        self.cap.close()
        self.cap.active = True
        with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
            self.recipe()
        with self.assertRaisesRegex(guards.PolicyError, 'ORIGINAL_INPUT_GUARD_REQUIRED'):
            guards._OwnedLeanRetainedInputs(self.root, self.job, self.references, None,
                self.selected, self.native, self.cap.handles, header_data=self.binding, reader_values=self.values)

    def test_real_duplicate_descriptors_keep_recipe_until_commit_without_replanning(self):
        with patch.object(guards, '_owned_lean_duplicate_handle', side_effect=self.native.duplicate):
            continuation = self.cap.duplicate()
        self.addCleanup(continuation.close)
        self.cap.close()
        with patch.object(inputs, 'resolve_file', side_effect=AssertionError('no reopen')):
            self.assertIs(continuation.claim(self.root, self.job, self.references, None, self.binding), self.selected)
            with closing(sqlite3.connect(':memory:')) as conn:
                conn.execute('CREATE TABLE result(value)')
                conn.execute('INSERT INTO result VALUES(?)', ('private descriptor continuation',))
                conn.commit()
                self.assertEqual(self.recipe(continuation), self.values['recipe'])
        with self.assertRaisesRegex(guards.PolicyError, 'TERMINAL_INPUT_RETENTION_ALREADY_CLAIMED'):
            continuation.claim(self.root, self.job, self.references, None, self.binding)
        continuation.close()
        with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
            self.recipe(continuation)

    def test_mid_duplicate_failure_closes_all_created_duplicates_and_keeps_originals_valid(self):
        copies = []
        def fail(native, handle):
            if len(copies) == 2:
                raise OSError('explicit private duplicate failure')
            value = self.native.duplicate(native, handle)
            copies.append(value)
            return value
        with patch.object(guards, '_owned_lean_duplicate_handle', side_effect=fail), self.assertRaisesRegex(OSError, 'duplicate failure'):
            self.cap.duplicate()
        self.assertTrue(all(self.native.closed[handle] == 1 for handle in copies))
        self.assertEqual(self.recipe(), self.values['recipe'])

    def test_reparse_or_type_change_is_checked_on_every_actual_handle_read(self):
        original = self.native.info
        target = self.cap.handles[-1][0]
        def changed(handle, kind, size):
            if handle == target and kind == 9:
                return (0x400).to_bytes(4, 'little') + bytes(4)
            return original(handle, kind, size)
        with patch.object(self.native, 'info', side_effect=changed), \
             self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_OBJECT_TYPE_CHANGED'):
            self.recipe()


@unittest.skipUnless(os.name == 'nt', 'actual Windows no-write/no-delete/NTFS handles required')
class WindowsLiveReaderRecipeTests(ObserverFixture):
    actual_native_calls = existing_adoption.WindowsNativePlanningAdoptionTests.actual_native_calls

    def setUp(self):
        super().setUp()
        self.job = {'build_id': 'B-private-live-recipe', 'build_kind': 'LEAN_FILE',
            'validated_target': self.source_ref['path'], 'source_fingerprint': self.source_ref['sha256'],
            'task_id': self.observe_id}
        self.references = [self.source_ref, *(self.binding[k] for k in capsule.REFERENCE_FIELDS)]
        check = patch.object(guards, '_guard_protocol', return_value=(evidence_io, protocol))
        check.start(); self.addCleanup(check.stop)

    def guard(self, retained):
        return guards._owned_lean_input_guard(self.root, self.references, header_data=self.binding,
                                             environment={}, job=self.job, retained=retained)

    def test_actual_guard_hashes_every_file_once_and_recipe_reads_do_no_path_resolution(self):
        retained = []
        with self.actual_native_calls() as actual:
            with self.guard(retained) as selected:
                self.assertIsNone(planning._current())
                refs = {path: ref for path, ref in zip(selected['paths'], selected['files'], strict=True)}
                refs.update({self.root / ref['path']: ref for ref in self.references})
                self.assertEqual(Counter(actual['hashes']), Counter((r['bytes'], r['sha256']) for r in refs.values()))
                cap = retained[0]
                with patch.object(inputs, 'resolve_file', side_effect=AssertionError('duplicate whole-reader resolution')), \
                     patch.object(headers, 'execution_recipe', side_effect=AssertionError('public recipe reentered')):
                    recipe = cap.reader_recipe(self.root, self.job, self.references, self.binding, selected)
                    before = cap.reader_observation(self.root, self.job, self.references, self.binding, selected, recipe)
                    after = cap.reader_observation(self.root, self.job, self.references, self.binding, selected, recipe)
                    self.assertEqual(before, after)
                protected = [self.root / self.source_ref['path'], self.root / 'lean-toolchain',
                             Path(recipe['toolchain']['tools']['lean']['path'])]
                for path in protected:
                    with self.subTest(path=path), self.assertRaises(OSError):
                        path.write_bytes(b'forbidden during actual native custody')
            self.assertFalse(cap.active)
            with self.assertRaisesRegex(guards.PolicyError, 'LIVE_INPUT_RETENTION_SCOPE'):
                cap.reader_recipe(self.root, self.job, self.references, self.binding, selected)

    def test_real_duplicate_handles_keep_recipe_and_source_locked_through_commit(self):
        retained = []
        duplicate = None
        try:
            with self.guard(retained) as selected:
                cap = retained[0]
                recipe = cap.reader_recipe(self.root, self.job, self.references, self.binding, selected)
                duplicate = cap.duplicate()
            source = self.root / self.source_ref['path']
            conn = sqlite3.connect(':memory:')
            try:
                conn.execute('CREATE TABLE result(value)')
                conn.execute('BEGIN')
                self.assertIs(duplicate.claim(self.root, self.job, self.references, None, self.binding), selected)
                with self.assertRaises(OSError):
                    source.write_bytes(b'forbidden before commit')
                conn.execute('INSERT INTO result VALUES(?)', ('private actual handle continuation',))
                conn.execute('COMMIT')
                self.assertEqual(duplicate.reader_recipe(self.root, self.job, self.references, self.binding, selected), recipe)
                with self.assertRaises(OSError):
                    source.write_bytes(b'forbidden after commit until scope release')
            finally:
                conn.close()
            duplicate.close()
            source.write_bytes(source.read_bytes())
        finally:
            if duplicate is not None:
                duplicate.close()

    def test_caller_failure_invalidates_capability_and_releases_all_original_handles(self):
        retained = []
        with self.actual_native_calls() as actual:
            with self.assertRaisesRegex(RuntimeError, 'caller failed'):
                with self.guard(retained):
                    handles = {handle for handle, _path, _directory in retained[0].handles}
                    raise RuntimeError('caller failed')
            self.assertFalse(retained[0].active)
            self.assertTrue(all(actual['closes'][handle] == 1 for handle in handles))
        source = self.root / self.source_ref['path']
        source.write_bytes(source.read_bytes())

    def test_full_hash_failure_cannot_mint_a_recipe_capability(self):
        retained = []
        with self.actual_native_calls() as actual:
            original = guards.native_files.full_hash
            def fail(stream, size):
                original(stream, size)
                return '0' * 64
            with patch.object(guards.native_files, 'full_hash', side_effect=fail), \
                 self.assertRaisesRegex(ValueError, 'V3_GUARDED_INPUT_CHANGED'):
                with self.guard(retained):
                    self.fail('changed content reached a live capability')
            self.assertEqual(retained, [])
            opened = [handle for handle, _path, _access, _share in actual['opens']]
            self.assertTrue(all(actual['closes'][handle] == 1 for handle in opened))
        source = self.root / self.source_ref['path']
        source.write_bytes(source.read_bytes())


if __name__ == '__main__':
    unittest.main()
