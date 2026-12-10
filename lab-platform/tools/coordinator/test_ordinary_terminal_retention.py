"""Small lifecycle checks; no repository DB, build, registry or copied evidence.

The two native checks need Windows and use only a temporary tiny file/directory.
Portable checks use the current shared owner through an explicit constructor
seam with fake native objects. Native checks retain real tiny NTFS handles;
they test duplication and sharing, not original-guard minting or qualification.
"""
from __future__ import annotations

import os
from pathlib import Path
import pickle
import sys
import tempfile
import unittest
from unittest.mock import patch


import build_input_guards as guards

SOURCE = Path(guards.__file__)
PolicyError = guards.PolicyError
Retention = guards._OwnedLeanRetainedInputs


class FakeNative:
    def __init__(self):
        self.api = self
        self.closed, self.checked, self.duplicates = [], [], []
        self.fail_duplicate = self.fail_check = None

    def CloseHandle(self, handle):
        self.closed.append(handle)

    def verify_path(self, handle, path, *, directory=False):
        self.checked.append((handle, path, directory))
        if handle == self.fail_check:
            raise OSError("path changed")

    def info(self, handle, kind, size):
        original = handle - 100 if handle >= 100 else handle
        if original not in (1, 2):
            raise AssertionError(("unknown fake handle", handle))
        if (kind, size) == (18, 24):
            return original.to_bytes(24, "little")
        if (kind, size) == (9, 8):
            return (0x10 if original == 1 else 0).to_bytes(4, "little") + bytes(4)
        raise AssertionError((kind, size))

    def duplicate(self, handle):
        if handle == self.fail_duplicate:
            raise OSError("duplicate failed")
        self.duplicates.append(handle)
        return handle + 100


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.root = SOURCE.parent.resolve()
        self.job = {"build_id": "B-20261127T000000Z-test", "task_id": "task"}
        self.refs = [{"path": "source.lean", "bytes": 1, "sha256": "a" * 64}]
        self.cert = {"manifest": {"path": "manifest.json", "bytes": 1, "sha256": "b" * 64}}
        self.header = {"schema": "metadata", "basis": {"path": "basis.json"}}
        self.selected = {"file_count": 1, "bytes": 1, "paths": [self.root / "source.lean"]}
        self.native = FakeNative()
        self.handles = [(1, self.root, True), (2, self.root / "source.lean", False)]
        self.token = self.make_token()
        self.patch = patch.object(guards, "_owned_lean_duplicate_handle",
            new=lambda native, handle: native.duplicate(handle))
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def make_token(self, *, header=False):
        return Retention(self.root, self.job, self.refs, None if header else self.cert,
            self.selected, self.native, self.handles, header_data=self.header if header else None,
            _origin=guards._RETENTION_ORIGIN)

    def check(self, token=None, **changes):
        args = dict(root=self.root, job=self.job, references=self.refs, certification=self.cert)
        args.update(changes)
        return (token or self.token).require_current(**args)

    def clone(self):
        result = self.token.duplicate()
        self.addCleanup(result.close)
        return result

    def test_live_selection_is_same_verified_object(self):
        self.assertIs(self.check(), self.selected)

    def test_wrong_root_is_rejected(self):
        with self.assertRaises(PolicyError):
            self.check(root=self.root / "other")

    def test_other_build_cannot_claim_live_authority(self):
        with self.assertRaises(PolicyError):
            self.check(job={**self.job, "build_id": "B-other"})

    def test_changed_input_hash_is_rejected(self):
        with self.assertRaises(PolicyError):
            self.check(references=[{**self.refs[0], "sha256": "c" * 64}])

    def test_changed_manifest_is_rejected(self):
        with self.assertRaises(PolicyError):
            self.check(certification={"manifest": {"path": "other"}})

    def test_expired_original_cannot_authorize_summary(self):
        self.token.close()
        with self.assertRaises(PolicyError):
            self.check()

    def test_header_selection_has_its_own_exact_binding(self):
        token = self.make_token(header=True)
        self.assertIs(token.require_current(self.root, self.job, self.refs, None, self.header), self.selected)
        with self.assertRaises(PolicyError):
            token.require_current(self.root, self.job, self.refs, None, {"schema": "other"})

    def test_mixed_purposes_are_rejected(self):
        token = Retention(self.root, self.job, self.refs, self.cert, self.selected,
            self.native, self.handles, header_data=self.header, _origin=guards._RETENTION_ORIGIN)
        with self.assertRaises(PolicyError):
            token.require_current(self.root, self.job, self.refs, self.cert, self.header)

    def test_input_scope_is_copied_at_creation(self):
        self.refs[0]["sha256"] = "f" * 64
        with self.assertRaises(PolicyError):
            self.check()

    def test_original_is_not_a_terminal_handoff(self):
        with self.assertRaises(PolicyError):
            self.token.claim(self.root, self.job, self.refs, self.cert)

    def test_duplicate_survives_original_scope_close(self):
        cloned = self.clone()
        self.token.close()
        self.assertIs(self.check(cloned), self.selected)
        self.assertEqual(self.native.duplicates, [1, 2])

    def test_terminal_handoff_can_be_claimed_only_once(self):
        cloned = self.clone()
        self.assertIs(cloned.claim(self.root, self.job, self.refs, self.cert), self.selected)
        with self.assertRaises(PolicyError):
            cloned.claim(self.root, self.job, self.refs, self.cert)

    def test_closed_handoff_cannot_be_claimed(self):
        cloned = self.clone()
        cloned.close()
        with self.assertRaises(PolicyError):
            cloned.claim(self.root, self.job, self.refs, self.cert)

    def test_close_checks_and_closes_each_duplicate_once(self):
        cloned = self.clone()
        cloned.close()
        cloned.close()
        self.assertEqual(self.native.closed, [102, 101])
        self.assertEqual({handle for handle, _, _ in self.native.checked}, {101, 102})

    def test_partial_duplicate_failure_closes_created_handles(self):
        self.native.fail_duplicate = 2
        with self.assertRaises(OSError):
            self.token.duplicate()
        self.assertEqual(self.native.closed, [101])
        self.assertTrue(self.token.active)

    def test_path_check_failure_still_closes_all_duplicates(self):
        cloned = self.clone()
        self.native.fail_check = 102
        with self.assertRaises(OSError):
            cloned.close()
        self.assertEqual(self.native.closed, [102, 101])
        self.assertFalse(cloned.active)

    def test_continuation_cannot_fork_another_authority(self):
        with self.assertRaises(PolicyError):
            self.clone().duplicate()

    def test_token_cannot_be_pickled_into_a_receipt(self):
        with self.assertRaisesRegex(TypeError, "NO_SERIALIZED_AUTHORITY"):
            pickle.dumps(self.token)


@unittest.skipUnless(os.name == "nt", "requires actual Windows handle semantics")
class WindowsRetentionTests(unittest.TestCase):
    def retained_file(self, folder, *, guard_directory=False, guard_file=True):
        sys.path.insert(0, str(SOURCE.parent))
        import windows_file_identity as native_files
        import ctypes
        root = Path(folder).resolve()
        path = root / "tiny.lean"
        path.write_bytes(b"example : True := True.intro\n")
        native = native_files.WindowsFile()
        originals, handles = [], []
        if guard_directory:
            directory = native.open(str(root), 0x81, 3, None, 3, 0x02200000, None)
            self.assertNotEqual(directory, ctypes.c_void_p(-1).value)
            originals.append(directory)
            handles.append((directory, root, True))
        if guard_file:
            handle = native.open(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
            self.assertNotEqual(handle, ctypes.c_void_p(-1).value)
            originals.append(handle)
            handles.append((handle, path, False))
        original = None
        try:
            original = Retention(root, {"build_id": "B-test"}, [], {"manifest": {}},
                {"paths": [path]}, native, handles, _origin=guards._RETENTION_ORIGIN)
            retained = original.duplicate()
        finally:
            if original is not None:
                original.close()
            for item in originals:
                native.api.CloseHandle(item)
        return path, retained

    def test_duplicate_keeps_write_and_delete_denied_after_original_close(self):
        with tempfile.TemporaryDirectory(dir=os.environ["R11_TEST_TMP_ROOT"]) as folder:
            path, retained = self.retained_file(folder)
            try:
                with self.assertRaises(PermissionError):
                    path.write_bytes(b"changed")
                with self.assertRaises(PermissionError):
                    path.unlink()
            finally:
                retained.close()
            path.write_bytes(b"released")
            self.assertEqual(path.read_bytes(), b"released")

    def test_duplicated_directory_guard_keeps_rename_denied(self):
        with tempfile.TemporaryDirectory(dir=os.environ["R11_TEST_TMP_ROOT"]) as parent:
            folder = Path(parent) / "guarded"
            folder.mkdir()
            path, retained = self.retained_file(str(folder), guard_directory=True, guard_file=False)
            try:
                with self.assertRaises(PermissionError):
                    folder.rename(folder.with_name("renamed"))
            finally:
                retained.close()
            folder.rename(folder.with_name("renamed"))


if __name__ == "__main__":
    unittest.main()
