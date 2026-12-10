"""Private path/handle lifetime tests; no native run, Main event or proof credit."""
import hashlib
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import os
from pathlib import Path, PurePosixPath
import subprocess
import struct
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import fresh_artifact as fresh
import planning_input_paths as planning
import basis_portfolio as portfolio
import scoped_l4_read_snapshot_r122 as snapshots


class PlanningPathTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.file = self.root / "source.lean"
        self.file.write_bytes(b"first")
        self.ref = {"location": "repository", **inputs.root_reference(self.root, self.file)}

    def test_outside_scope_always_uses_original_path_check(self):
        with patch.object(inputs, "_plain", wraps=inputs._plain) as checked:
            self.assertEqual(inputs.plain(self.file), self.file)
            self.assertEqual(inputs.plain(self.file), self.file)
        self.assertEqual(checked.call_count, 2)
        self.assertIsNone(planning._current())

    def test_relative_component_checks_equal_the_previous_posix_canonical_rule(self):
        components = ("", ".", "..", "a", "with space", "群", "a.", "a ",
                      "a:b", "a\\b", "a\nb", "a\x00b")
        for first in components:
            for last in components:
                value = first + "/" + last
                valid = (bool(value) and "\\" not in value and ":" not in value
                    and not value.startswith("/")
                    and all(part not in {"", ".", ".."} for part in value.split("/"))
                    and str(PurePosixPath(value)) == value)
                with self.subTest(path=value):
                    if valid:
                        self.assertEqual(inputs.relative(value), value)
                    else:
                        with self.assertRaises(ValueError):
                            inputs.relative(value)
        for value in (None, True, 1, self.file, {}, []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inputs.relative(value)

    def test_absolute_path_reuse_does_not_cache_a_relative_working_directory(self):
        self.assertIs(planning._absolute(self.file), self.file)
        previous = Path.cwd()
        nested = self.root / "nested"
        nested.mkdir()
        try:
            os.chdir(self.root)
            first = planning._absolute(Path("same.lean"))
            os.chdir(nested)
            second = planning._absolute(Path("same.lean"))
        finally:
            os.chdir(previous)
        self.assertEqual(first, self.root / "same.lean")
        self.assertEqual(second, nested / "same.lean")
        self.assertNotEqual(first, second)

    def test_nested_public_lifetimes_are_fresh_and_restore_only_live_parent(self):
        with planning._planning_scope() as outer:
            inputs.plain(self.file)
            with planning._planning_scope() as inner:
                self.assertIsNot(inner, outer)
                self.assertIs(planning._current(), inner)
                inputs.plain(self.file)
            self.assertTrue(inner.closed)
            self.assertIs(planning._current(), outer)
        self.assertTrue(outer.closed)
        self.assertIsNone(planning._current())
        with planning._planning_scope() as later:
            self.assertIsNot(later, outer)
            self.assertEqual(later.stats["plain_requests"], 0)

    def test_forged_or_cross_thread_scope_cannot_be_consumed(self):
        token = planning._ACTIVE.set(object())
        try:
            with self.assertRaisesRegex(ValueError, "PRIVATE_SCOPE_TYPE"):
                inputs.plain(self.file)
        finally:
            planning._ACTIVE.reset(token)
        errors = []
        with planning._planning_scope() as current:
            inputs.read_file(self.file, retain=True)
            def other_thread():
                token = planning._ACTIVE.set(current)
                try:
                    inputs.read_file(self.file, retain=True)
                except ValueError as exc:
                    errors.append(str(exc))
                finally:
                    planning._ACTIVE.reset(token)
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join()
        self.assertEqual(len(errors), 1)
        self.assertIn("PRIVATE_LIVE_CALL_REQUIRED", errors[0])

    def test_exception_releases_handles_and_disallows_closed_scope_use(self):
        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            with snapshots.evaluation(self.root) as window:
                with planning._reading_scope() as scope:
                    inputs.read_file(self.file, retain=True)
                    held_digest = window.digest(self.file, self.file.stat(), signed_archive=True)
                    if os.name == "nt":
                        self.assertEqual(held_digest, hashlib.sha256(b"first").hexdigest())
                        self.assertIn(self.file, window.files)
                    raise RuntimeError("fixture failure")
        self.assertIsNone(planning._current())
        self.assertIsNone(snapshots.current(self.root))
        self.assertTrue(window.closed)
        self.assertEqual(window.files, {})
        self.assertTrue(scope.closed)
        self.assertEqual(scope.held, {})
        self.assertEqual(scope.content_bytes, {})
        with self.assertRaisesRegex(ValueError, "PRIVATE_LIVE_CALL_REQUIRED"):
            scope.plain(self.file, inputs._plain)
        moved = self.root / "after-close.lean"
        self.file.rename(moved)
        self.assertEqual(moved.read_bytes(), b"first")

    def test_live_content_reuse_keeps_bytes_and_references_independent(self):
        expected = hashlib.sha256(b"first").hexdigest()
        original = hashlib.sha256
        with planning._planning_scope() as scope:
            with patch.object(inputs.hashlib, "sha256", wraps=original) as digest:
                first = inputs.read_file(self.file)
                first[1]["sha256"] = "0" * 64
                second = inputs.read_file(self.file)
                raw, third = inputs.read_file(self.file, retain=True)
                third["sha256"] = "1" * 64
                fourth = inputs.read_file(self.file, retain=True)
            self.assertEqual(second, (None, {"bytes": 5, "sha256": expected}))
            self.assertEqual(raw, b"first")
            self.assertIs(type(raw), bytes)
            self.assertEqual(fourth, (b"first", second[1]))
            self.assertEqual(digest.call_count, 2 if os.name == "nt" else 4)
            self.assertEqual(scope.stats["content_hits"], 2 if os.name == "nt" else 0)
            self.assertEqual(scope.stats["retained_byte_hits"], 1 if os.name == "nt" else 0)
        self.assertEqual(scope.content_references, {})
        self.assertEqual(scope.content_bytes, {})
        self.assertEqual(scope.content_bytes_used, 0)

    def test_cached_content_still_checks_each_requested_size_limit(self):
        with planning._planning_scope():
            inputs.read_file(self.file, retain=True)
            for retain in (False, True):
                with self.subTest(retain=retain), self.assertRaisesRegex(ValueError, "FILE_SIZE"):
                    inputs.read_file(self.file, limit=4, retain=retain)
                self.assertEqual(inputs.read_file(self.file, limit=5, retain=retain)[1]["bytes"], 5)

    def test_nested_scopes_do_not_inherit_content_and_restore_only_live_parent(self):
        original = hashlib.sha256
        with patch.object(inputs.hashlib, "sha256", wraps=original) as digest:
            with planning._planning_scope() as outer:
                first = inputs.read_file(self.file, retain=True)
                with planning._planning_scope() as inner:
                    self.assertFalse(inner.content_references)
                    self.assertFalse(inner.content_bytes)
                    self.assertEqual(inputs.read_file(self.file, retain=True), first)
                self.assertFalse(inner.content_references)
                self.assertFalse(inner.content_bytes)
                self.assertEqual(inputs.read_file(self.file, retain=True), first)
            self.assertFalse(outer.content_references)
            self.assertFalse(outer.content_bytes)
            self.assertEqual(outer.content_bytes_used, 0)
        self.assertEqual(digest.call_count, 2 if os.name == "nt" else 3)

    def test_content_reuse_never_crosses_closed_scope_or_restored_mtime(self):
        with planning._planning_scope():
            first = inputs.read_file(self.file, retain=True)
        before = self.file.stat()
        self.file.write_bytes(b"other")
        os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
        with planning._planning_scope():
            second = inputs.read_file(self.file, retain=True)
        self.assertEqual(first[0], b"first")
        self.assertEqual(second[0], b"other")
        self.assertEqual(first[1]["bytes"], second[1]["bytes"])
        self.assertNotEqual(first[1]["sha256"], second[1]["sha256"])
        self.assertEqual(second[1]["sha256"], hashlib.sha256(b"other").hexdigest())

    def test_unprotected_platform_fallback_rehashes_every_actual_read(self):
        original = hashlib.sha256
        with patch.object(planning.native_files, "WindowsFile", return_value=None):
            with planning._planning_scope() as scope:
                with patch.object(inputs.hashlib, "sha256", wraps=original) as digest:
                    first = inputs.read_file(self.file, retain=True)
                    second = inputs.read_file(self.file, retain=True)
                self.assertEqual(first, second)
                self.assertEqual(digest.call_count, 2)
                self.assertEqual(scope.content_references, {})
                self.assertEqual(scope.content_bytes, {})
                self.assertEqual(scope.content_bytes_used, 0)

    def test_retained_bytes_reuse_only_completed_hash_in_live_scope(self):
        expected = hashlib.sha256(b"first").hexdigest()
        original = hashlib.sha256
        with planning._planning_scope() as scope:
            with patch.object(inputs.hashlib, "sha256", wraps=original) as digest:
                first = inputs.read_file(self.file, retain=True)
                second = inputs.read_file(self.file, retain=True)
        self.assertEqual(digest.call_count, 1 if os.name == "nt" else 2)
        self.assertEqual(first, second)
        self.assertEqual(first[0], b"first")
        self.assertEqual(first[1]["sha256"], expected)
        self.assertEqual(scope.content_bytes, {})
        self.assertEqual(scope.content_bytes_used, 0)

    def test_failed_middle_release_still_attempts_all_handles_and_invalidates_scope(self):
        for middle in (False, OSError("fixture close error")):
            with self.subTest(middle=middle):
                closed = []
                def close(handle):
                    closed.append(handle)
                    if handle == 2:
                        if isinstance(middle, BaseException):
                            raise middle
                        return middle
                    return True
                scope = planning._PathScope()
                scope.native = SimpleNamespace(api=SimpleNamespace(CloseHandle=close),
                    verify_path=lambda *_args, **_kwargs: None, info=lambda *_args: b"same")
                scope.held = {self.root / str(n): (n, False, b"same") for n in (1, 2, 3)}
                scope.references["fixture"] = self.file
                with self.assertRaisesRegex((ValueError, OSError), "HANDLE_CLOSE_FAILED|fixture close error"):
                    scope.close()
                self.assertEqual(closed, [3, 2, 1])
                self.assertTrue(scope.closed)
                self.assertEqual(scope.held, {})
                self.assertEqual(scope.references, {})

    def test_post_scope_same_size_bytes_change_with_restored_mtime_is_rejected(self):
        reference = {k: self.ref[k] for k in ("path", "bytes", "sha256")}
        with planning._planning_scope():
            self.assertEqual(inputs.read_bound(self.root, reference), b"first")
        before = self.file.stat()
        self.file.write_bytes(b"other")
        os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
        with planning._planning_scope():
            with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                inputs.read_bound(self.root, reference)

    def test_reference_shape_and_root_containment_are_not_cached_away(self):
        with planning._planning_scope():
            self.assertEqual(inputs.resolve_file(self.root, self.root, self.ref), self.file)
            for changed in ({**self.ref, "path": "../source.lean"},
                            {**self.ref, "location": "unapproved"}, {**self.ref, "bytes": True}):
                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    inputs.resolve_file(self.root, self.root, changed)
        other = self.root / "other"
        other.mkdir()
        (other / self.ref["path"]).write_bytes(b"other")
        with planning._planning_scope():
            a = inputs.resolve_file(self.root, self.root, self.ref)
            b = inputs.resolve_file(other, other, self.ref)
            self.assertNotEqual(a, b)

    def test_different_hash_bindings_do_not_share_reference_cache_entries(self):
        with planning._planning_scope() as scope:
            inputs.resolve_file(self.root, self.root, self.ref)
            inputs.resolve_file(self.root, self.root, {**self.ref, "sha256": "0" * 64})
            self.assertEqual(scope.stats["reference_requests"], 2)
            self.assertEqual(scope.stats["reference_hits"], 0)
            with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                inputs.read_bound(self.root, {"path": self.ref["path"], "bytes": self.ref["bytes"], "sha256": "0" * 64})

    def test_private_read_continuation_owns_or_borrows_only_current_lifetime(self):
        with planning._reading_scope() as standalone:
            inputs.read_file(self.file)
        self.assertTrue(standalone.closed)
        with snapshots.evaluation(self.root) as window:
            with planning._reading_scope() as outer:
                first = inputs.read_file(self.file, retain=True)
                retained = outer.held.get(self.file)
            self.assertFalse(outer.closed)
            with snapshots.evaluation(self.root) as nested:
                self.assertIs(nested, window)
                with planning._reading_scope() as borrowed:
                    self.assertIs(borrowed, outer)
                    self.assertEqual(inputs.read_file(self.file, retain=True), first)
                    self.assertEqual(outer.held.get(self.file), retained)
            with snapshots.evaluation(self.root.parent) as other_window:
                self.assertIsNot(other_window, window)
                with planning._reading_scope() as other_scope:
                    self.assertIsNot(other_scope, outer)
                    self.assertEqual(inputs.read_file(self.file, retain=True), first)
            self.assertTrue(other_window.closed)
            self.assertTrue(other_scope.closed)
            self.assertIs(snapshots.current(self.root), window)
            self.assertIs(planning._current(), outer)
        self.assertTrue(window.closed)
        self.assertTrue(outer.closed)
        self.assertIsNone(snapshots.current(self.root))
        self.assertIsNone(planning._current())

    def test_private_read_continuation_rechecks_owner_on_exit(self):
        with planning._planning_scope() as outer:
            token = None
            try:
                with self.assertRaisesRegex(ValueError, "PRIVATE_LIVE_CALL_REQUIRED"):
                    with planning._reading_scope() as borrowed:
                        self.assertIs(borrowed, outer)
                        token = planning._ACTIVE.set(None)
            finally:
                if token is not None:
                    planning._ACTIVE.reset(token)
            self.assertIs(planning._current(), outer)
        self.assertTrue(outer.closed)

    @unittest.skipUnless(os.name == "nt", "real retained native interval")
    def test_private_read_continuation_cannot_borrow_suspended_native_owner(self):
        with planning._planning_scope() as outer:
            inputs.read_file(self.file)
            original = outer.held[self.file]
            with outer._native_interval():
                self.assertIsNone(planning._current())
                with planning._reading_scope() as separate:
                    self.assertIsNot(separate, outer)
                    inputs.read_file(self.file)
                    self.assertNotEqual(separate.held[self.file][0], original[0])
                self.assertTrue(separate.closed)
            self.assertIs(planning._current(), outer)
            self.assertEqual(outer.held[self.file], original)


@unittest.skipUnless(os.name == "nt", "actual Windows sharing and reparse tests")
class WindowsPlanningPathTests(unittest.TestCase):
    setUp = PlanningPathTests.setUp

    def test_reopened_stream_rejects_another_file_id_and_keeps_original(self):
        other = self.root / "wrong-file.lean"
        other.write_bytes(b"other")
        copied = []
        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            inputs.plain(other)
            handle, _, identity = scope.held[self.file]
            wrong = scope.held[other][0]
            def replaced(*_args):
                temporary = planning.native_files.duplicate_handle(scope.native, wrong)
                copied.append(temporary)
                return temporary
            with patch.object(scope.native.api, "ReOpenFile", side_effect=replaced):
                with self.assertRaisesRegex(ValueError, "REOPENED_FILE_ID_CHANGED"):
                    with planning._read_stream(self.file):
                        self.fail("wrong file was exposed")
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            self.assertEqual(len(copied), 1)
            with self.assertRaises(OSError):
                os.get_handle_inheritable(copied[0])
            with self.assertRaises(OSError):
                self.file.write_bytes(b"changed")
        self.file.write_bytes(b"after")

    def test_reopen_failure_has_no_path_or_duplicate_fallback(self):
        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            handle, _, identity = scope.held[self.file]
            def failed(*_args):
                ctypes.set_last_error(5)
                return ctypes.c_void_p(-1).value
            with patch.object(scope.native.api, "ReOpenFile", side_effect=failed), \
                    patch.object(scope.native, "open", side_effect=AssertionError("path fallback")), \
                    patch.object(planning.native_files, "duplicate_handle",
                                 side_effect=AssertionError("duplicate fallback")):
                with self.assertRaises(OSError):
                    with planning._read_stream(self.file):
                        self.fail("failed reopen was consumed")
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            with self.assertRaises(OSError):
                self.file.rename(self.root / "forbidden.lean")
            with planning._read_stream(self.file) as stream:
                self.assertEqual(stream.read(), b"first")

    def test_reopened_stream_crt_failure_closes_only_temporary_handle(self):
        import msvcrt
        copied = []
        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            handle, _, identity = scope.held[self.file]
            original_reopen = scope.native.api.ReOpenFile
            original_reopen.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
            original_reopen.restype = wintypes.HANDLE
            def recorded(*args):
                temporary = original_reopen(*args)
                copied.append(temporary)
                return temporary
            with patch.object(scope.native.api, "ReOpenFile", side_effect=recorded), \
                    patch.object(msvcrt, "open_osfhandle", side_effect=OSError("CRT failure")):
                with self.assertRaisesRegex(OSError, "CRT failure"):
                    with planning._read_stream(self.file):
                        self.fail("failed CRT stream was exposed")
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            self.assertEqual(len(copied), 1)
            with self.assertRaises(OSError):
                os.get_handle_inheritable(copied[0])
            with planning._read_stream(self.file) as stream:
                self.assertEqual(stream.read(), b"first")

    def test_reopened_stream_preserves_original_pointer_and_checks_both_handles(self):
        import msvcrt
        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            handle, _, identity = scope.held[self.file]
            move = scope.native.api.SetFilePointerEx
            move.argtypes = [wintypes.HANDLE, ctypes.c_longlong,
                             ctypes.POINTER(ctypes.c_longlong), wintypes.DWORD]
            move.restype = wintypes.BOOL
            position = ctypes.c_longlong()
            self.assertTrue(move(handle, 3, ctypes.byref(position), 0))
            with patch.object(scope.native, "info", wraps=scope.native.info) as checked:
                with planning._read_stream(self.file) as stream:
                    temporary = msvcrt.get_osfhandle(stream.fileno())
                    self.assertNotEqual(temporary, handle)
                    self.assertEqual(stream.read(), b"first")
            identities = [call.args[0] for call in checked.call_args_list if call.args[1:] == (18, 24)]
            self.assertGreaterEqual(identities.count(handle), 2)
            self.assertGreaterEqual(identities.count(temporary), 2)
            self.assertTrue(move(handle, 0, ctypes.byref(position), 1))
            self.assertEqual(position.value, 3)
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            with self.assertRaises(OSError):
                self.file.write_bytes(b"changed")
        self.file.write_bytes(b"after")

    def test_temporary_crt_descriptor_and_native_handle_are_not_inheritable(self):
        import msvcrt

        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            handle, _directory, identity = scope.held[self.file]
            self.assertFalse(os.get_handle_inheritable(handle))
            with planning._read_stream(self.file) as stream:
                self.assertFalse(os.get_inheritable(stream.fileno()))
                duplicate = msvcrt.get_osfhandle(stream.fileno())
                self.assertFalse(os.get_handle_inheritable(duplicate))
                self.assertEqual(scope.native.info(handle, 18, 24), identity)
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            self.assertFalse(os.get_handle_inheritable(handle))

    def test_retained_content_read_never_reopens_the_path(self):
        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            handle, _directory, identity = scope.held[self.file]
            with patch.object(Path, "open", side_effect=AssertionError("path reopened")), \
                    patch.object(scope.native, "open", side_effect=AssertionError("native path reopened")):
                first = inputs.read_file(self.file, retain=True)
                second = inputs.read_file(self.file, retain=True)
            self.assertEqual(first, second)
            self.assertEqual(first[0], b"first")
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            with self.assertRaises(OSError):
                self.file.write_bytes(b"other")
        self.file.write_bytes(b"after")

    def test_failed_duplicate_stream_preserves_original_and_resets_next_read(self):
        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            handle, _directory, identity = scope.held[self.file]
            with self.assertRaisesRegex(RuntimeError, "read failure"):
                with planning._read_stream(self.file) as stream:
                    self.assertEqual(stream.read(2), b"fi")
                    raise RuntimeError("read failure")
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            with planning._read_stream(self.file) as stream:
                self.assertEqual(stream.read(), b"first")
        moved = self.root / "closed-stream.lean"
        self.file.rename(moved)
        self.assertEqual(moved.read_bytes(), b"first")

    def test_unentered_retained_stream_cannot_outlive_its_scope(self):
        with planning._planning_scope():
            inputs.plain(self.file)
            reader = planning._read_stream(self.file)
        with self.assertRaisesRegex(ValueError, "PRIVATE_LIVE_CALL_REQUIRED"):
            with reader:
                self.fail("closed scope was consumed")

    def test_retained_stream_rejects_substituted_original_file_handle(self):
        other = self.root / "different-object.lean"
        other.write_bytes(b"other")
        with planning._planning_scope() as scope:
            inputs.plain(self.file)
            inputs.plain(other)
            original = scope.held[self.file]
            scope.held[self.file] = (scope.held[other][0], False, original[2])
            try:
                with self.assertRaisesRegex(ValueError, "CONTENT_FILE_ID_CHANGED"):
                    inputs.read_file(self.file, retain=True)
            finally:
                scope.held[self.file] = original

    def test_retained_parent_skips_rewalking_but_checks_new_child_handle(self):
        other = self.root / "second.lean"
        other.write_bytes(b"second")
        original = Path.resolve
        visited = []
        def resolving(path, *args, **kwargs):
            visited.append(path)
            return original(path, *args, **kwargs)
        with planning._planning_scope() as scope:
            inputs.plain(self.root)
            with patch.object(Path, "resolve", resolving), \
                    patch.object(scope.native, "verify_path", wraps=scope.native.verify_path) as checked:
                inputs.plain(self.file)
                inputs.plain(other)
                self.assertEqual(visited, [])
                self.assertEqual([call.args[1] for call in checked.call_args_list], [self.file, other])
            with self.assertRaises(OSError):
                other.write_bytes(b"change")
        self.assertTrue(scope.closed)
        self.assertFalse(scope.held)
        other.write_bytes(b"after")

    def test_retained_parent_still_rejects_dotdot_ads_and_win32_name_alias(self):
        aliases = (self.root / "..", Path(str(self.file) + ":stream"),
                   Path(str(self.file) + "."), Path("\\\\?\\" + str(self.file)))
        with planning._planning_scope():
            inputs.plain(self.root)
            for alias in aliases:
                with self.subTest(alias=alias), self.assertRaises(ValueError):
                    inputs.plain(alias)
            self.assertEqual(inputs.plain(self.file), self.file)

    def test_retained_parent_still_rejects_an_actual_short_name_alias(self):
        long_file = self.root / "long-native-file-name.lean"
        long_file.write_bytes(b"short name control")
        api = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
        api.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        api.restype = wintypes.DWORD
        buffer = ctypes.create_unicode_buffer(32768)
        count = api(str(long_file), buffer, len(buffer))
        if not 0 < count < len(buffer):
            self.skipTest("volume has no usable short-name API result")
        alias = self.root / Path(buffer.value).name
        if alias == long_file:
            self.skipTest("8.3 names are disabled on this fixture volume")
        self.assertEqual(alias.read_bytes(), b"short name control")
        with planning._planning_scope():
            inputs.plain(self.root)
            with self.assertRaisesRegex(ValueError, "HANDLE_NAME_CHANGED|NONCANONICAL"):
                inputs.plain(alias)
            self.assertEqual(inputs.plain(long_file), long_file)

    def test_actual_file_rewrite_and_rename_block_until_scope_closes(self):
        moved = self.root / "moved.lean"
        with snapshots.evaluation(self.root):
            with planning._reading_scope() as scope:
                inputs.resolve_file(self.root, self.root, self.ref)
                inputs.resolve_file(self.root, self.root, self.ref)
                self.assertEqual(scope.stats["reference_hits"], 1)
                self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"first")
                retained = scope.held[self.file]
            self.assertFalse(scope.closed)
            with self.assertRaises(OSError):
                self.file.write_bytes(b"other")
            with self.assertRaises(OSError):
                self.file.rename(moved)
            with self.assertRaises(OSError):
                self.file.unlink()
            with planning._reading_scope() as next_phase:
                self.assertIs(next_phase, scope)
                self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"first")
                self.assertEqual(scope.held[self.file], retained)
                self.assertEqual(scope.stats["retained_byte_hits"], 1)
        self.assertTrue(scope.closed)
        self.file.rename(moved)
        moved.write_bytes(b"other")
        self.assertEqual(moved.read_bytes(), b"other")

    def test_parent_directory_cannot_be_renamed_while_paths_are_retained(self):
        folder = self.root / "parent"
        folder.mkdir()
        leaf = folder / "leaf"
        leaf.write_bytes(b"private")
        moved = self.root / "renamed"
        target = self.root / "reparse-target"
        target.mkdir()
        empty_probe = self.root / "empty-reparse-control"
        empty_probe.mkdir()
        with planning._planning_scope() as scope:
            inputs.plain(leaf)
            inputs.plain(empty_probe)
            self.assertIsNone(fresh._plain_path(leaf))
            self.assertIsNone(fresh._plain_path(empty_probe))
            with self.assertRaises(OSError):
                leaf.write_bytes(b"changed")
            with self.assertRaises(OSError):
                leaf.unlink()
            with self.assertRaises(OSError):
                folder.rename(moved)
            # Attribute access is not blocked by share flags. The retained
            # child keeps its parent nonempty, so turning it into a junction
            # must still fail even through a FILE_WRITE_ATTRIBUTES handle.
            native = scope.native
            substitute = ("\\??\\" + str(target)).encode("utf-16-le")
            printed = str(target).encode("utf-16-le")
            names = substitute + b"\x00\x00" + printed + b"\x00\x00"
            data = struct.pack("<IHHHHHH", 0xA0000003, 8 + len(names), 0,
                               0, len(substitute), len(substitute) + 2, len(printed)) + names
            def attempt(path):
                handle = native.open(str(path), 0x100, 7, None, 3, 0x02200000, None)
                if handle == ctypes.c_void_p(-1).value:
                    raise ctypes.WinError(ctypes.get_last_error())
                def change(code, payload):
                    # SET/DELETE accept no output buffer; the generic ioctl
                    # reader's 512-byte output makes NTFS return error 87.
                    raw = ctypes.create_string_buffer(payload)
                    returned = wintypes.DWORD()
                    if not native.api.DeviceIoControl(handle, code, raw, len(payload),
                            None, 0, ctypes.byref(returned), None):
                        raise ctypes.WinError(ctypes.get_last_error())
                changed = False
                failure = None
                try:
                    try:
                        change(0x900A4, data)
                        changed = True
                        flags, _unused = struct.unpack("<II", native.info(handle, 9, 8))
                        self.assertTrue(flags & 0x400, "successful control must set reparse attribute")
                        with self.assertRaisesRegex(ValueError, "REPARSE_OR_WRONG_TYPE|HANDLE_NAME_CHANGED"):
                            fresh._plain_path(path)
                    except OSError as exc:
                        failure = exc.winerror
                finally:
                    try:
                        if changed:
                            change(0x900AC, struct.pack("<IHH", 0xA0000003, 0, 0))
                            flags, _unused = struct.unpack("<II", native.info(handle, 9, 8))
                            self.assertFalse(flags & 0x400, "control reparse point must be removed")
                            self.assertIsNone(fresh._plain_path(path))
                    finally:
                        self.assertTrue(native.api.CloseHandle(handle))
                return changed, failure
            self.assertEqual(attempt(empty_probe), (True, None),
                             "control must prove the exact reparse buffer and access work")
            self.assertEqual(attempt(folder), (False, 145),
                             "retained parent must refuse with ERROR_DIR_NOT_EMPTY")
        folder.rename(moved)
        self.assertTrue((moved / "leaf").is_file())

    def test_real_junction_is_refused_even_inside_private_scope(self):
        target, link = self.root / "target", self.root / "junction"
        target.mkdir()
        (target / "leaf").write_bytes(b"private")
        made = subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(link), str(target)],
                              capture_output=True)
        self.assertEqual(made.returncode, 0, (made.stdout, made.stderr))
        self.addCleanup(link.rmdir)
        with planning._planning_scope():
            with self.assertRaisesRegex(ValueError, "REPARSE|NONCANONICAL"):
                inputs.plain(link / "leaf")

    def test_final_handle_check_is_mandatory_and_failure_still_closes_all(self):
        windows, scopes = [], []
        def fixture_report(root, key, proposed, *, observed, expected_binding):
            window = snapshots.current(root)
            windows.append(window)
            with planning._reading_scope() as scope:
                scopes.append(scope)
                inputs.read_file(self.file, retain=True)
            self.assertEqual(window.digest(self.file, self.file.stat(), signed_archive=True),
                             hashlib.sha256(b"first").hexdigest())
            observed.append({"asset_id": key, "contract_sha256": "0" * 64,
                "certificate_sha256": "1" * 64, "snapshot_sha256": "2" * 64,
                "evidence_sha256": "3" * 64})
            return {"proposal_checked": True, "assets": {key: {
                "contract": {"dependency_requirements": []}, "snapshot": {},
                "current_asset_evidence": {"status": portfolio.VALID}}}}

        def final_verdict(root, contract, snapshot, proposed):
            self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"first")
            scope, window = scopes[0], windows[0]
            original_verify = scope.native.verify_path
            def fail_only_after_read_window_release(*args, **kwargs):
                if window.closed:
                    raise ValueError("fixture final identity failure")
                return original_verify(*args, **kwargs)
            scope.native.verify_path = fail_only_after_read_window_release
            return {"status": portfolio.VALID}

        # Only mathematical report/verdict production is synthetic. The public
        # acceptance return path and both real native handle lifetimes are used.
        with patch.object(portfolio, "_per_asset_report", side_effect=fixture_report), \
                patch.object(portfolio._static_theorem_tree_lineage,
                             "is_incremental_certificate", return_value=False), \
                patch.object(portfolio, "validate_asset_acceptance",
                             side_effect=final_verdict) as final_check:
            errors, checked = portfolio.validated_acceptance_inputs(
                self.root, {"asset_id": "fixture"})
        self.assertEqual(final_check.call_count, 1)
        self.assertEqual(errors, ["fixture final identity failure"])
        self.assertIsNone(checked)
        self.assertTrue(windows[0].closed)
        self.assertEqual(windows[0].files, {})
        self.assertTrue(scopes[0].closed)
        self.assertEqual(scopes[0].held, {})
        self.assertEqual(scopes[0].content_bytes, {})
        self.assertIsNone(snapshots.current(self.root))
        self.assertIsNone(planning._current())
        moved = self.root / "released.lean"
        self.file.rename(moved)
        moved.write_bytes(b"other")


    def test_transaction_read_lifetimes_release_before_write_stage(self):
        moved = self.root / "transaction-write.lean"
        with snapshots.transaction_evaluation(self.root, "fixture transaction") as transaction:
            self.assertIsNone(planning._current())
            with snapshots.evaluation(self.root) as nested:
                self.assertIs(nested, transaction)
                with planning._reading_scope() as first_scope:
                    first = inputs.read_file(self.file, retain=True)
            self.assertTrue(first_scope.closed)
            self.assertEqual(first_scope.held, {})
            self.assertIsNone(planning._current())
            self.file.write_bytes(b"other")
            self.file.rename(moved)
            with snapshots.evaluation(self.root) as later:
                self.assertIs(later, transaction)
                with planning._reading_scope() as later_scope:
                    self.assertIsNot(later_scope, first_scope)
                    second = inputs.read_file(moved, retain=True)
            self.assertTrue(later_scope.closed)
            self.assertNotEqual(first[1]["sha256"], second[1]["sha256"])
            self.assertEqual(second[0], b"other")
            self.assertIsNone(planning._current())
        self.assertTrue(transaction.closed)
        self.assertIsNone(snapshots.current(self.root))

    def test_retained_bytes_overflow_reuses_only_bounded_completed_reads(self):
        second, overflow, large = (self.root / name for name in ("second", "overflow", "large"))
        second.write_bytes(b"1234567")
        overflow.write_bytes(b"123456")
        large.write_bytes(b"123456789")
        contents = {self.file: b"first", second: b"1234567",
                    overflow: b"123456", large: b"123456789"}
        original = planning._read_stream
        with patch.object(planning, "_MAX_RETAINED_BYTES", 12), \
                patch.object(planning, "_MAX_RETAINED_FILE_BYTES", 8):
            with planning._planning_scope() as scope:
                with patch.object(planning, "_read_stream", wraps=original) as reads:
                    for path, expected in contents.items():
                        for _ in range(2):
                            raw, observed = inputs.read_file(path, retain=True)
                            self.assertEqual(raw, expected)
                            self.assertEqual(observed, {"bytes": len(expected),
                                "sha256": hashlib.sha256(expected).hexdigest()})
                self.assertEqual(reads.call_count, 6)
                self.assertEqual(set(scope.content_bytes), {self.file, second})
                self.assertEqual(scope.content_bytes_used, 12)
                self.assertEqual(scope.stats["retained_byte_hits"], 2)
            self.assertEqual(scope.content_bytes, {})
            self.assertEqual(scope.content_bytes_used, 0)

    def test_cached_bound_read_keeps_reference_and_size_failure_order(self):
        reference = {k: self.ref[k] for k in ("path", "bytes", "sha256")}
        with planning._planning_scope() as scope:
            raw, observed = inputs.read_file(self.file, retain=True)
            observed["sha256"] = "0" * 64
            self.assertEqual(inputs.read_bound(self.root, reference), b"first")
            for changed in ({**reference, "sha256": "0" * 64},
                            {**reference, "bytes": 6}):
                with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                    inputs.read_bound(self.root, changed)
            with self.assertRaisesRegex(ValueError, "^LEAN_INPUT_MANIFEST:FILE_SIZE$"):
                inputs.read_bound(self.root, {**reference, "sha256": "0" * 64}, limit=4)
            with self.assertRaises(ValueError):
                inputs.read_bound(self.root, {**reference, "path": "../source.lean"})
            self.assertEqual(inputs.read_bound(self.root, reference), raw)
            self.assertGreater(scope.stats["retained_byte_hits"], 0)


    def test_partial_read_never_seeds_bytes_and_exception_exit_invalidates_cache(self):
        original = planning._read_stream
        @contextmanager
        def failed_stream(path):
            with original(path) as stream:
                calls = 0
                def read(_size):
                    nonlocal calls
                    calls += 1
                    if calls > 1:
                        raise RuntimeError("partial read failure")
                    return stream.read(2)
                yield SimpleNamespace(fileno=stream.fileno, read=read)
        with self.assertRaisesRegex(RuntimeError, "^outer failure$"):
            with planning._planning_scope() as scope:
                with patch.object(planning, "_read_stream", failed_stream):
                    with self.assertRaisesRegex(RuntimeError, "^partial read failure$"):
                        inputs.read_file(self.file, retain=True)
                self.assertEqual(scope.content_references, {})
                self.assertEqual(scope.content_bytes, {})
                self.assertEqual(scope.content_bytes_used, 0)
                self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"first")
                self.assertEqual(scope.content_bytes_used, 5)
                raise RuntimeError("outer failure")
        self.assertTrue(scope.closed)
        self.assertEqual(scope.held, {})
        self.assertEqual(scope.content_bytes, {})
        self.assertEqual(scope.content_bytes_used, 0)
        self.file.write_bytes(b"after")
        self.assertEqual(self.file.read_bytes(), b"after")

    def test_cached_bytes_reject_substituted_retained_object(self):
        other = self.root / "other-object.lean"
        other.write_bytes(b"other")
        with planning._planning_scope() as scope:
            self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"first")
            self.assertEqual(inputs.read_file(other, retain=True)[0], b"other")
            original = scope.held[self.file]
            scope.held[self.file] = scope.held[other]
            try:
                with self.assertRaisesRegex(ValueError, "CONTENT_OBJECT_NOT_RETAINED"):
                    inputs.read_file(self.file, retain=True)
            finally:
                scope.held[self.file] = original
            self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"first")


    def test_artifact_owner_public_binding_uses_actual_canonical_handle(self):
        self.assertIs(fresh._plain_path, planning.artifact_path)
        with planning._planning_scope() as scope:
            inputs.read_file(self.file, retain=True)
            handle, directory, identity = scope.held[self.file]
            actual = scope.native.verify_path(handle, self.file, directory=directory)
            self.assertEqual(str(actual), str(self.file.resolve()))
            self.assertEqual(scope.native.info(handle, 18, 24), identity)
            with patch.object(Path, "resolve", side_effect=AssertionError("re-resolved held path")), \
                    patch.object(Path, "lstat", side_effect=AssertionError("rewalked held ancestry")):
                self.assertIsNone(fresh._plain_path(self.file))
                self.assertIsNone(fresh._plain_path(self.root))
            self.assertEqual(fresh._read_regular(self.file), b"first")
            self.assertEqual(scope.stats["artifact_path_hits"], 3)

    def test_artifact_owner_case_alias_and_invalid_spellings_take_original_path(self):
        alias = Path(str(self.file).swapcase())
        self.assertEqual(alias, self.file)
        self.assertNotEqual(str(alias), str(self.file))
        original = Path.resolve
        walked = []
        def resolving(path, *args, **kwargs):
            walked.append(str(path))
            return original(path, *args, **kwargs)
        with planning._planning_scope() as scope:
            inputs.read_file(self.file, retain=True)
            with patch.object(Path, "resolve", resolving):
                self.assertIsNone(fresh._plain_path(alias))
            self.assertEqual(walked, [str(alias)])
            self.assertEqual(scope.stats["artifact_path_hits"], 0)
            with patch.object(Path, "resolve", side_effect=AssertionError("relative must reject first")):
                with self.assertRaisesRegex(ValueError, "^FRESH_ARTIFACT_PATH_NOT_CANONICAL$"):
                    fresh._plain_path(Path("source.lean"))
            for invalid in (self.root / ".." / self.root.name / self.file.name,
                            Path(str(self.file) + ".")):
                with self.subTest(path=invalid), self.assertRaisesRegex(
                        ValueError, "^FRESH_ARTIFACT_PATH_NOT_CANONICAL$"):
                    fresh._plain_path(invalid)
            self.assertEqual(scope.stats["artifact_path_hits"], 0)

    def test_artifact_owner_cold_and_unprotected_missing_paths_preserve_policy(self):
        missing = self.root / "not-created" / "new.olean"
        original = Path.resolve
        walked = []
        def resolving(path, *args, **kwargs):
            walked.append(str(path))
            return original(path, *args, **kwargs)
        with patch.object(Path, "resolve", resolving):
            self.assertIsNone(fresh._plain_path(self.file))
            self.assertIsNone(fresh._plain_path(missing))
            with patch.object(planning.native_files, "WindowsFile", return_value=None):
                with planning._planning_scope() as scope:
                    self.assertIsNone(fresh._plain_path(self.file))
                    self.assertIsNone(fresh._plain_path(missing))
                    self.assertEqual(scope.held, {})
                    self.assertEqual(scope.stats["artifact_path_hits"], 0)
        self.assertEqual(walked, [str(self.file), str(missing)] * 2)
        self.assertFalse(missing.exists())
        self.assertFalse(missing.parent.exists())


    def test_artifact_owner_cross_thread_closed_and_suspended_scopes(self):
        errors = []
        with planning._planning_scope() as outer:
            inputs.read_file(self.file, retain=True)
            fresh._plain_path(self.file)
            def other_thread():
                token = planning._ACTIVE.set(outer)
                try:
                    fresh._plain_path(self.file)
                except ValueError as exc:
                    errors.append(str(exc))
                finally:
                    planning._ACTIVE.reset(token)
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join()
            self.assertEqual(len(errors), 1)
            self.assertIn("PRIVATE_LIVE_CALL_REQUIRED", errors[0])
            original = Path.resolve
            walked = []
            def resolving(path, *args, **kwargs):
                walked.append(str(path))
                return original(path, *args, **kwargs)
            with outer._native_interval(), patch.object(Path, "resolve", resolving):
                self.assertIsNone(planning._current())
                self.assertIsNone(fresh._plain_path(self.file))
            self.assertEqual(walked, [str(self.file)])
            self.assertEqual(outer.stats["artifact_path_hits"], 1)
        token = planning._ACTIVE.set(outer)
        try:
            with self.assertRaisesRegex(ValueError, "PRIVATE_LIVE_CALL_REQUIRED"):
                fresh._plain_path(self.file)
        finally:
            planning._ACTIVE.reset(token)
        token = planning._ACTIVE.set(object())
        try:
            with self.assertRaisesRegex(ValueError, "^FRESH_ARTIFACT_PATH_NOT_CANONICAL$"):
                fresh._plain_path(Path("relative"))
            with self.assertRaisesRegex(ValueError, "PRIVATE_SCOPE_TYPE"):
                fresh._plain_path(self.file)
        finally:
            planning._ACTIVE.reset(token)

    def test_artifact_owner_close_and_same_size_replacement_recheck_new_object(self):
        before = self.file.stat()
        with planning._planning_scope() as first:
            inputs.read_file(self.file, retain=True)
            fresh._plain_path(self.file)
            first_identity = first.held[self.file][2]
            self.assertEqual(first.stats["artifact_path_hits"], 1)
        retired = self.root / "original-retired.lean"
        self.file.rename(retired)
        self.file.write_bytes(b"other")
        os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
        with planning._planning_scope() as second:
            self.assertIsNone(fresh._plain_path(self.file))
            self.assertEqual(fresh._read_regular(self.file), b"other")
            self.assertEqual(second.stats["artifact_path_hits"], 0)
            self.assertEqual(inputs.read_file(self.file, retain=True)[0], b"other")
            self.assertNotEqual(second.held[self.file][2], first_identity)
            self.assertIsNone(fresh._plain_path(self.file))
            self.assertEqual(second.stats["artifact_path_hits"], 1)
        self.assertEqual(retired.read_bytes(), b"first")

    def test_artifact_owner_substituted_handle_and_identity_fail_closed(self):
        other = self.root / "other-path.lean"
        other.write_bytes(b"other")
        with planning._planning_scope() as scope:
            inputs.read_file(self.file, retain=True)
            inputs.read_file(other, retain=True)
            original = scope.held[self.file]
            scope.held[self.file] = scope.held[other]
            try:
                with self.assertRaisesRegex(ValueError, "HANDLE_NAME_CHANGED"):
                    fresh._plain_path(self.file)
            finally:
                scope.held[self.file] = original
            scope.held[self.file] = (original[0], original[1],
                                     bytes(value ^ 255 for value in original[2]))
            try:
                with patch.object(Path, "resolve", side_effect=AssertionError("identity failure fell back")):
                    with self.assertRaisesRegex(ValueError, "PATH_FILE_ID_CHANGED"):
                        fresh._plain_path(self.file)
            finally:
                scope.held[self.file] = original
            self.assertEqual(scope.stats["artifact_path_hits"], 0)
            self.assertIsNone(fresh._plain_path(self.file))
            self.assertEqual(scope.stats["artifact_path_hits"], 1)



    def test_artifact_unheld_child_reuses_only_checked_live_ancestor(self):
        original_lstat = Path.lstat
        walked = []
        def lstat(path, *args, **kwargs):
            walked.append(str(path))
            return original_lstat(path, *args, **kwargs)
        with planning._planning_scope() as scope:
            inputs.plain(self.root)
            self.assertNotIn(self.file, scope.held)
            held_before = tuple(scope.held.items())
            handle, directory, identity = scope.held[self.root]
            self.assertTrue(directory)
            with patch.object(Path, "lstat", lstat), \
                    patch.object(scope.native, "verify_path", wraps=scope.native.verify_path) as verified, \
                    patch.object(scope.native, "info", wraps=scope.native.info) as info:
                self.assertIsNone(fresh._plain_path(self.file))
            self.assertEqual(walked, [str(self.file)])
            verified.assert_any_call(handle, self.root, directory=True)
            info.assert_any_call(handle, 18, 24)
            self.assertEqual(tuple(scope.held.items()), held_before)
            self.assertEqual(scope.stats["artifact_ancestor_hits"], 1)
            with self.assertRaises(OSError):
                self.root.rename(self.root.with_name(self.root.name + "-moved"))
        self.assertTrue(scope.closed)
        self.assertEqual(scope.held, {})

    def test_artifact_unheld_child_rejects_retained_ancestor_identity_change(self):
        original_lstat = Path.lstat
        walked = []
        def lstat(path, *args, **kwargs):
            walked.append(str(path))
            return original_lstat(path, *args, **kwargs)
        with planning._planning_scope() as scope:
            inputs.plain(self.root)
            original = scope.held[self.root]
            scope.held[self.root] = (original[0], original[1],
                                    bytes(value ^ 255 for value in original[2]))
            try:
                with patch.object(Path, "lstat", lstat):
                    with self.assertRaisesRegex(ValueError, "PATH_FILE_ID_CHANGED"):
                        fresh._plain_path(self.file)
            finally:
                scope.held[self.root] = original
            self.assertEqual(walked, [str(self.file)])
            self.assertEqual(scope.stats["artifact_ancestor_hits"], 0)

    def test_artifact_ancestor_alias_and_unheld_junction_keep_original_checks(self):
        target, link = self.root / "target", self.root / "junction"
        target.mkdir()
        (target / "leaf").write_bytes(b"private")
        made = subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(link), str(target)],
                              capture_output=True)
        self.assertEqual(made.returncode, 0, (made.stdout, made.stderr))
        self.addCleanup(link.rmdir)
        alias = Path(str(self.root).swapcase()) / self.file.name
        self.assertEqual(alias.parent, self.root)
        self.assertNotEqual(str(alias.parent), str(self.root))
        original_lstat = Path.lstat
        walked = []
        def lstat(path, *args, **kwargs):
            walked.append(str(path))
            return original_lstat(path, *args, **kwargs)
        with planning._planning_scope() as scope:
            inputs.plain(self.root)
            with patch.object(Path, "lstat", lstat):
                self.assertIsNone(fresh._plain_path(alias))
            self.assertIn(str(alias.parent), walked)
            with patch.object(Path, "lstat",
                              side_effect=AssertionError("junction must fail before ancestry")):
                with self.assertRaisesRegex(ValueError, "^FRESH_ARTIFACT_PATH_NOT_CANONICAL$"):
                    fresh._plain_path(link / "leaf")




@unittest.skipUnless(os.name == "nt", "actual retained Windows file objects")
class SourceHeaderLifetimeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.module = "Fixture.Stable"
        self.source = self.root / ".lake/packages/pkg/Fixture/Stable.lean"
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"prelude\nimport Alpha\nimport Beta\n")
        self.artifact = self.root / ".lake/packages/pkg/.lake/build/lib/lean/Fixture/Stable.olean"
        self.artifact.parent.mkdir(parents=True)
        self.artifact.write_bytes(b"fixture")

    def observe(self, packages=("pkg",)):
        return inputs._module_source_observation(
            self.root, self.root / "toolchain", packages, self.module)

    def test_same_protected_content_reuses_parse_without_sharing_returns(self):
        with patch.object(inputs, "_header", wraps=inputs._header) as parse:
            with planning._planning_scope() as owner:
                first = self.observe()
                self.assertEqual(first[3], ["Alpha", "Beta"])
                first[2]["sha256"] = "0" * 64
                first[3].append("Poison")
                first[1].append(self.root / "poison.olean")
                second = self.observe()
                self.assertEqual(second[1], [self.artifact])
                self.assertEqual(second[3], ["Alpha", "Beta"])
                self.assertEqual(second[2]["sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())
                self.assertEqual(parse.call_count, 1)
                self.assertEqual(owner.stats["source_header_hits"], 1)
            self.assertEqual(owner.source_headers, {})
            self.assertEqual(owner.source_header_bytes, 0)

    def test_nested_and_closed_owners_reparse_actual_replaced_source(self):
        before = self.source.stat()
        with patch.object(inputs, "_header", wraps=inputs._header) as parse:
            with planning._planning_scope():
                old = self.observe()[2]
                with planning._planning_scope():
                    self.observe()
                self.observe()
                self.assertEqual(parse.call_count, 2)
            self.source.write_bytes(self.source.read_bytes().replace(b"Beta", b"Zeta"))
            os.utime(self.source, ns=(before.st_atime_ns, before.st_mtime_ns))
            with planning._planning_scope():
                new = self.observe()
                self.assertEqual(new[3], ["Alpha", "Zeta"])
                self.assertNotEqual(new[2], old)
            self.assertEqual(parse.call_count, 3)

    def test_cached_header_keeps_ambiguity_size_and_file_identity_refusals(self):
        with planning._planning_scope() as owner:
            self.observe()
            duplicate = self.root / ".lake/packages/other/Fixture/Stable.lean"
            duplicate.parent.mkdir(parents=True)
            duplicate.write_bytes(b"prelude")
            with self.assertRaisesRegex(inputs.ManifestError, "UNMAPPED_OR_AMBIGUOUS_MODULE"):
                self.observe(("pkg", "other"))
            with patch.object(inputs, "MAX_SOURCE_BYTES", 1):
                with self.assertRaisesRegex(inputs.ManifestError, "FILE_SIZE"):
                    self.observe()
            with patch.object(owner.native, "info", return_value=b"changed identity"):
                with self.assertRaisesRegex(planning.PlanningPathError, "CONTENT_FILE_ID_CHANGED"):
                    self.observe()

    def test_capacity_and_unprotected_readers_keep_actual_parsing(self):
        with patch.object(inputs, "_header", wraps=inputs._header) as parse:
            with patch.object(planning, "_MAX_SOURCE_HEADER_BYTES", 0):
                with planning._planning_scope() as owner:
                    self.observe()
                    self.observe()
                    self.assertEqual(owner.source_headers, {})
            self.assertEqual(parse.call_count, 2)
            with patch.object(planning.native_files, "WindowsFile", return_value=None):
                with planning._planning_scope() as owner:
                    self.observe()
                    self.observe()
                    self.assertEqual(owner.source_headers, {})
            self.observe()
            self.observe()
            self.assertEqual(parse.call_count, 6)

    def test_cached_header_still_derives_each_actual_artifact_selection(self):
        self.source.write_bytes(b"module\nprelude\nimport Alpha\n")
        for suffix in inputs.PARTS:
            self.artifact.with_name("Stable." + suffix).write_bytes(b"fixture")
        with planning._planning_scope(), patch.object(inputs, "_header", wraps=inputs._header) as parse:
            self.assertEqual(len(self.observe()[1]), len(inputs.PARTS))
            with patch.object(inputs, "PARTS", (*inputs.PARTS, "missing")):
                with self.assertRaises((OSError, inputs.ManifestError)):
                    self.observe()
            self.assertEqual(parse.call_count, 1)


if __name__ == "__main__":
    unittest.main()
