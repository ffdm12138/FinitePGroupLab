"""Actual shared execution contracts; private files only, no compiler or DB clone."""
from pathlib import Path
import json
import os
import tempfile
import unittest

import build_intent_policy as policy
import build_neg_cache as fingerprints
import build_task_scope as task_scope
import self0_execution_contract as self0


class ExecutionContractTests(unittest.TestCase):
    def test_canonical_commands_reject_project_roots_and_reserved_fallback(self):
        cases = (('LEAN_FILE', 'FinitePGroups/Fixture.lean', 'B1'),
                 ('LAKE_MODULE', 'FinitePGroups.Fixture', 'B2'),
                 ('BASIS_REPLAY', policy.EXTERNAL_REPLAY, 'B2'))
        for kind, target, resource in cases:
            with self.subTest(kind=kind):
                value = policy.build_policy(kind, target)
                self.assertEqual(value['resource_class'], resource)
                self.assertEqual(value['command'], policy.build_intent_to_command(kind, target))
        for kind, target in (('LAKE_PROJECT_CHECK', ''),
                             ('LAKE_MODULE', 'FinitePGroups'),
                             ('LAKE_MODULE', 'finitepgroups.audit.fullcertification'),
                             ('LEAN_FILE', 'FinitePGroups.lean'),
                             ('BASIS_REPLAY', policy.FULL_REPLAY)):
            with self.subTest(kind=kind, target=target):
                for entry in (policy.build_policy, policy.build_intent_to_command):
                    with self.assertRaisesRegex(ValueError, 'FULL_BUILD_FORBIDDEN'):
                        entry(kind, target)
        # A historical parser still describes the original command; this does
        # not authorize execution through the current entry point.
        self.assertEqual(policy._recorded_intent_command('LAKE_MODULE', 'FinitePGroups'),
                         ['lake', 'build', 'FinitePGroups'])
        wide = {'task_id': 'TASK-UNRELATED', 'read_set': ['work/'], 'write_set': ['work/']}
        self.assertFalse(task_scope.task_scope_allows_build(
            wide, 'work/session/native_engineering_leaf.lean', 'LEAN_FILE'))
        self.assertTrue(self0._self0_command([self0._SELF0_TAG, self0._SELF0_TARGET]))
        self.assertFalse(self0._self0_command([self0._SELF0_TAG, self0._SELF0_TARGET + 'x']))

    def test_current_ordinary_fingerprint_reads_content_after_same_size_mtime_restore(self):
        with tempfile.TemporaryDirectory(prefix='execution-fingerprint-') as directory:
            root = Path(directory).resolve()
            (root / 'FinitePGroups').mkdir()
            source = root / 'FinitePGroups/Fixture.lean'
            dependency = root / 'FinitePGroups/Dependency.lean'
            source.write_bytes(b'import FinitePGroups.Dependency\nexample : True := True.intro\n')
            dependency.write_bytes(b'def value : Nat := 1\n')
            lock = root / 'lean-toolchain'
            lock.write_bytes(b'leanprover/lean4:v4.24.0\n')
            argv = ['lake', 'env', 'lean', source.relative_to(root).as_posix()]
            key, raw = fingerprints.ordinary_content_fingerprint(root, 'B1', argv, argv[-1])
            row = {'class': 'B1', 'cmd': json.dumps(argv), 'content_key': key,
                   'content_fingerprint': raw}
            self.assertTrue(fingerprints.ordinary_job_inputs_current(root, row))
            for path in (dependency, lock):
                original = path.read_bytes()
                before = path.stat()
                changed = original.replace(b'1', b'2', 1) if path == dependency else original.replace(b'24', b'25')
                self.assertEqual(len(original), len(changed))
                path.write_bytes(changed)
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                with self.subTest(path=path.name):
                    self.assertFalse(fingerprints.ordinary_job_inputs_current(root, row))
                path.write_bytes(original)
                self.assertTrue(fingerprints.ordinary_job_inputs_current(root, row))
            self.assertFalse(fingerprints.ordinary_job_inputs_current(root, dict(row, content_key='')))
            self.assertFalse(fingerprints.ordinary_job_inputs_current(root,
                dict(row, content_fingerprint=json.dumps({'class': 'B1', 'argv': argv, 'paid': True}))))


if __name__ == '__main__':
    unittest.main()
