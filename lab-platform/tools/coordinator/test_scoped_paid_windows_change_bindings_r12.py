"""Exercise public stream parity, real NTFS handle lineage, and the Main-only seal."""

import hashlib
import json
import mmap
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace

import scoped_paid_windows_change_bindings_r12 as paid
import scoped_leaf_producer_r12 as producer
import theorem_tree_leaf as leaf
import build_input_manifest as current_inputs
import planning_input_paths as planning


class Authority(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY, event_type TEXT, agent TEXT, "
                        "task_id TEXT, run_id TEXT, payload TEXT)")
        self.ref = {"path": paid.REL, "bytes": 27, "sha256": "9" * 64}
        self.payload = dict(kind=paid.KIND, build_id=paid.BUILD, source_event=61632, manifest=self.ref)

    def event(self, kind="PROGRESS", agent="main", task=paid.TASK, run=paid.RUN, payload=None):
        self.db.execute("INSERT INTO events VALUES ((SELECT coalesce(max(event_id),61632)+1 FROM events),"
                        "?,?,?,?,?)", (kind, agent, task, run, json.dumps(payload or self.payload)))

    def test_unsigned_worker_wrong_task_and_run(self):
        self.event(agent="worker")
        self.event(task="unrelated")
        self.event(run="unrelated")
        self.event(kind="BUILD_PASS")
        self.assertIsNone(paid.registration(self.db))
        self.event()
        self.assertEqual(paid.registration(self.db), self.ref)

    def test_corrupt_and_conflicting_seal(self):
        self.event()
        self.event(payload=dict(self.payload, manifest=dict(self.ref, sha256="1" * 64)))
        with self.assertRaisesRegex(ValueError, "CONFLICTING"):
            paid.registration(self.db)

    def test_wrong_public_path_or_original_producer(self):
        for payload in [dict(self.payload, source_event=61631),
                        dict(self.payload, manifest=dict(self.ref, path="worker/unsigned.json"))]:
            self.db.execute("DELETE FROM events")
            self.event(payload=payload)
            with self.assertRaises(ValueError):
                paid.registration(self.db)

    def test_signed_manifest_validates_each_entry_and_original(self):
        origin = {"example": 1}
        obj = dict(schema=paid.SCHEMA, origin=origin, host={"os": 1},
                   artifact_map=paid.ORIGINAL_MAP, tokens={})
        def decode():
            return paid.decode(json.dumps(obj).encode(), origin, {"os": 1})
        self.assertEqual(decode(), {})
        obj["tokens"] = {"a": {"sha256": "0" * 64}}
        with self.assertRaisesRegex(ValueError, "SEALED_TOKENS"):
            decode()
        obj["tokens"] = {}
        obj["origin"] = {"example": 2}
        with self.assertRaisesRegex(ValueError, "SEALED_ORIGIN"):
            decode()

    def test_corrupt_authenticated_manifest_fails_before_reader(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            path = root / paid.REL
            path.parent.mkdir(parents=True)
            path.write_text("modified")
            with patch.object(paid, "readonly", return_value=sqlite3.connect(":memory:")), \
                 patch.object(paid, "registration", return_value=self.ref), \
                 patch.object(paid, "warm_origin") as original:
                if os.name == "nt":
                    with self.assertRaises(ValueError):
                        paid.trusted_reader(root)
                    original.assert_not_called()

    def test_same_verified_helper_bytes_are_executed(self):
        actual = producer._paid_change_reader()
        self.assertEqual(actual.PUBLICATION, paid.PUBLICATION)
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "scoped_leaf_producer_r12.py"
            helper = fake.with_name("scoped_paid_windows_change_bindings_r12.py")
            helper.write_text("raise AssertionError('substitution executed')", encoding="utf-8")
            with patch.object(producer, "__file__", str(fake)):
                with self.assertRaisesRegex(ValueError, "PAID_CHANGE_READER_CHANGED"):
                    producer._paid_change_reader()

    def test_profile_requires_exact_build_target_reference_and_phase(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            profile = root / paid.PROFILE_DIR
            profile.mkdir(parents=True)
            bid = "B-20261121T071513Z-5324f162"
            target = "Example.lean"
            ref = {"path": f".coord/build_exit/{bid}.module.setup.json", "bytes": 5, "sha256": "f"*64}
            selection = {"schema": "SCOPED_PAID_MAP_PROFILE_SELECTION_V1", "runs": [
                {"build_id": bid, "target": target, "setup": ref, "phases": ["prepare"]}]}
            self.assertIsNone(paid.selected_profile(root, target, "prepare", ref))
            (profile / "main_selected_profile_runs.json").write_text(json.dumps(selection))
            scope = paid.selected_profile(root, target, "prepare", ref)
            self.assertIsNotNone(scope)
            self.assertIsNone(paid.selected_profile(root, target, "finish", ref))
            self.assertIsNone(paid.selected_profile(root, "Wrong", "prepare", ref))
            self.assertIsNone(paid.selected_profile(root, target, "prepare", dict(ref, bytes=6)))
            paid.record_profile(root, scope, paid.time.perf_counter_ns(), paid.time.process_time_ns(),
                                None, {"files": 1})
            files = list(profile.glob("*.paid-map-prepare-*.json"))
            self.assertEqual(len(files), 1)
            data = json.loads(files[0].read_bytes())
            self.assertEqual(data["setup"], ref)
            self.assertEqual(data["pid"], os.getpid())
            self.assertGreaterEqual(data["elapsed_ns"], 0)


@unittest.skipUnless(os.name == "nt", "real local Windows file handles required")
class ActualWindows(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.path = self.root / "current.olean"
        self.path.write_bytes(b"original")
        self.api = paid.WindowsFile()

    def seed(self):
        reader = paid.Reader(self.root, seeding=True, api=self.api)
        first = reader.read(self.path)
        self.assertEqual(first, leaf.file_bytes(self.root, self.path)[1])
        self.assertEqual(reader.hashed_bytes, 8)
        self.assertIn("current.olean", reader.tokens, "host must support an authenticated NTFS CLOSE")
        return reader.tokens

    def test_exact_close_requires_current_guarded_bytes(self):
        tokens = self.seed()
        reader = paid.Reader(self.root, tokens, api=self.api)
        self.assertEqual(reader.read(self.path), leaf.file_bytes(self.root, self.path)[1])
        self.assertEqual((reader.hits, reader.hashed_bytes), (0, 8))
        # These are lexical names only: no path below is opened or qualified.
        self.assertEqual(paid.logical_path(self.root, self.root), ".")
        self.assertEqual(paid.logical_path(self.root, self.root / "Sub" / "FILE.olean"), "Sub/FILE.olean")
        self.assertEqual(paid.logical_path(type(self.root)(str(self.root).upper()), self.path), "current.olean")
        self.assertEqual(paid.logical_path(self.root, self.root / "missing" / ".." / "file"), "missing/../file")
        outside = self.root.parent / (self.root.name + "-outside") / "file"
        self.assertEqual(paid.logical_path(self.root, outside), str(outside))
        drive = "Z:" if self.root.drive.upper() != "Z:" else "Y:"
        foreign = type(self.path)(drive + "/lexical-only/file")
        self.assertEqual(paid.logical_path(self.root, foreign), str(foreign))
        relative = type(self.path)("relative.olean")
        self.assertEqual(paid.logical_path(self.root, relative), "relative.olean")
        self.assertEqual(paid.logical_path(str(self.root), self.path), "current.olean")
        calls = []
        class CustomPath(type(self.path)):
            def is_relative_to(self, root):
                calls.append("custom-is-relative")
                return False
            def relative_to(self, root):
                raise AssertionError("custom predicate must remain authoritative")
        custom = CustomPath(self.path)
        self.assertEqual(paid.logical_path(self.root, custom), str(custom))
        self.assertEqual(calls, ["custom-is-relative"])
        values = [str(self.root), str(outside.parent)]
        class ChangingRoot:
            def __fspath__(self):
                calls.append("fspath")
                return values.pop(0)
        calls.clear()
        with self.assertRaises(ValueError):
            paid.logical_path(ChangingRoot(), self.path)
        self.assertEqual(calls, ["fspath", "fspath"])
        calls.clear()
        def bad_posix():
            calls.append("as-posix")
            raise ValueError("synthetic-as-posix")
        class CustomResult:
            def is_relative_to(self, root):
                calls.append("predicate")
                return True
            def relative_to(self, root):
                calls.append("relative")
                return SimpleNamespace(as_posix=bad_posix)
        with self.assertRaisesRegex(ValueError, "synthetic-as-posix"):
            paid.logical_path(self.root, CustomResult())
        self.assertEqual(calls, ["predicate", "relative", "as-posix"])
        with patch.object(CustomResult, "is_relative_to", side_effect=RuntimeError("synthetic-predicate")):
            with self.assertRaisesRegex(RuntimeError, "synthetic-predicate"):
                paid.logical_path(self.root, CustomResult())

    def test_replacement_and_restore_do_not_reuse(self):
        tokens = self.seed()
        stamp = self.path.stat()
        replacement = self.root / "next"
        replacement.write_bytes(b"replaced")
        os.utime(replacement, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        os.replace(replacement, self.path)
        reader = paid.Reader(self.root, tokens, api=self.api)
        self.assertEqual(reader.read(self.path)["sha256"], hashlib.sha256(b"replaced").hexdigest())
        self.assertEqual((reader.hits, reader.hashed_bytes), (0, 8))

    def test_inplace_change_with_open_metadata_handle(self):
        # Ordinary content writes with a still-open metadata observer must invalidate the sealed bytes.
        h = self.api.open(str(self.path), 0x80, 7, None, 3, 0, None)
        self.assertNotEqual(h, paid.ctypes.c_void_p(-1).value)
        self.addCleanup(self.api.api.CloseHandle, h)
        tokens = self.seed()
        stamp = self.path.stat()
        self.path.write_bytes(b"modified")
        os.utime(self.path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        reader = paid.Reader(self.root, tokens, api=self.api)
        self.assertEqual(reader.read(self.path)["sha256"], hashlib.sha256(b"modified").hexdigest())
        self.assertEqual((reader.hits, reader.hashed_bytes), (0, 8))

    def test_epoch_checkpoint_and_capability_fallback_are_per_file(self):
        tokens = self.seed()
        name = "current.olean"
        for patch_token in [dict(tokens[name], checkpoint=2**63-1),
                            dict(tokens[name], identity=[*tokens[name]["identity"][:2], 0, 1])]:
            reader = paid.Reader(self.root, {name: patch_token}, api=self.api)
            self.assertEqual(reader.read(self.path), leaf.file_bytes(self.root, self.path)[1])
            self.assertEqual((reader.hits, reader.hashed_bytes), (0, 8))
        for method in ("status", "last_was_close"):
            with patch.object(self.api, method, side_effect=OSError("capability unavailable")):
                reader = paid.Reader(self.root, tokens, api=self.api)
                self.assertEqual(reader.read(self.path), leaf.file_bytes(self.root, self.path)[1])
                self.assertEqual((reader.hits, reader.hashed_bytes), (0, 8))
        with patch.object(self.api, "closed_checkpoint", side_effect=PermissionError()):
            reader = paid.Reader(self.root, seeding=True, api=self.api)
            reader.read(self.path)
            self.assertEqual((reader.hashed_bytes, reader.unsealable, reader.tokens), (8, 1, {}))

    def test_writer_and_writable_mapping_refuse_even_via_hardlink(self):
        tokens = self.seed()
        alias = self.root / "link"
        os.link(self.path, alias)
        with alias.open("r+b") as writer:
            reader = paid.Reader(self.root, tokens, api=self.api)
            with self.assertRaises(OSError):
                reader.read(self.path)
            view = mmap.mmap(writer.fileno(), 0, access=mmap.ACCESS_WRITE)
        try:
            with self.assertRaises(OSError):
                reader.read(self.path)
        finally:
            view.close()
        self.assertEqual(reader.hashed_bytes, 0)

    def test_canonical_map_rehashes_unheld_files_after_owner_exit(self):
        root = self.root
        project = root / ".lake" / "sample.olean"
        core = root / "pin/lib/lean/Core.olean"
        lib = root / "pin/bin/runtime.dll"
        for path in (project, core, lib):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode())
        setup = root / "setup.json"
        setup.write_text(json.dumps({"importArts": {"Sample": [[str(project)]]}}))
        ref = leaf.file_bytes(root, setup)[1]
        args = (root, setup, root / "pin")
        old = producer.artifact_map_digest(*args, reference=ref)
        seed = paid.Reader(root, seeding=True)
        self.assertEqual(old, producer._artifact_map_digest(*args, reference=ref, content_reader=seed))
        warm = paid.Reader(root, seed.tokens)
        self.assertEqual(old, producer._artifact_map_digest(*args, reference=ref, content_reader=warm))
        self.assertEqual((warm.hits, warm.hashed_bytes), (0, old["bytes"]))
        project.write_bytes(b"new")
        warm = paid.Reader(root, seed.tokens)
        result = producer._artifact_map_digest(*args, reference=ref, content_reader=warm)
        self.assertNotEqual(result, old)
        self.assertEqual(result, producer.artifact_map_digest(*args, reference=ref))
        self.assertEqual((warm.hits, warm.hashed_bytes), (0, result["bytes"]))
        with self.assertRaisesRegex(ValueError, "NATIVE_PARENT_INPUTS_CHANGED"):
            producer._artifact_map_digest(*args, reference=ref, content_reader=warm,
                                        parent={"module": "New", "historical_complete_map": old})

    def test_registered_manifest_never_substitutes_for_current_guarded_bytes(self):
        root = self.root
        core = root / "pin/lib/lean/Core.olean"
        core.parent.mkdir(parents=True)
        core.write_bytes(b"abc")
        origin = {"fixture": "original Main interval"}
        seeder = paid.Reader(root, seeding=True)
        original = seeder.read(core)
        machine = paid.host_binding(root)
        manifest = {"schema": paid.SCHEMA, "origin": origin, "host": machine,
                    "artifact_map": paid.ORIGINAL_MAP, "tokens": seeder.tokens}
        path = root / paid.REL
        path.parent.mkdir(parents=True)
        raw = json.dumps(manifest, sort_keys=True).encode()
        path.write_bytes(raw)
        reference = leaf.file_bytes(root, path)[1]
        with patch.object(paid, "warm_origin", return_value=origin), \
             patch.object(paid, "readonly", side_effect=lambda root: sqlite3.connect(":memory:")), \
             patch.object(paid, "registration", return_value=None) as registration:
            self.assertIsNone(paid.trusted_reader(root))
            registration.return_value = reference
            reader = paid.trusted_reader(root)
            self.assertEqual(reader.read(core), original)
            self.assertEqual((reader.hits, reader.hashed_bytes), (0, 3))
            core.write_bytes(b"xyz")
            reader = paid.trusted_reader(root)
            self.assertEqual(reader.read(core), leaf.file_bytes(root, core)[1])
            self.assertNotEqual(reader.read(core), original)
            self.assertEqual((reader.hits, reader.hashed_bytes), (0, 6))
            path.write_bytes(raw + b" ")
            with self.assertRaises(ValueError):
                paid.trusted_reader(root)

    def test_live_current_reader_uses_one_original_object_and_complete_sha(self):
        reader = paid.Reader(self.root)
        with planning._planning_scope() as scope:
            first = reader.read(self.path)
            original = scope.held[self.path]
            with patch.object(scope.native, "open", side_effect=AssertionError("reopened held file")):
                second = reader.read(self.path)
                _, third = current_inputs.read_file(self.path)
            self.assertEqual(first, second)
            self.assertEqual(third, {k:first[k] for k in ("bytes", "sha256")})
            self.assertEqual(scope.held[self.path], original)
            self.assertEqual(scope.stats["content_hashes"], 1)
            self.assertEqual(scope.stats["content_hits"], 2)
            self.assertEqual(reader.metrics()["open_count"], 1)
            self.assertEqual(reader.metrics()["read_requests"], 2)
            self.assertEqual(reader.retained_hits, 1)
            self.assertEqual(reader.hashed_bytes, 8)
            first["sha256"] = "0" * 64
            self.assertEqual(reader.read(self.path), second)
        self.assertTrue(scope.closed)
        self.assertEqual(scope.content_references, {})

    def test_current_reader_never_reuses_across_closed_scope_or_restored_mtime(self):
        reader = paid.Reader(self.root)
        with planning._planning_scope():
            old = reader.read(self.path)
        stamp = self.path.stat()
        self.path.write_bytes(b"modified")
        os.utime(self.path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with planning._planning_scope():
            new = reader.read(self.path)
        self.assertEqual(old["bytes"], new["bytes"])
        self.assertNotEqual(old["sha256"], new["sha256"])
        self.assertEqual(new["sha256"], hashlib.sha256(b"modified").hexdigest())
        self.assertEqual(reader.retained_hits, 0)
        self.assertEqual(reader.metrics()["open_count"], 2)
        self.assertEqual(reader.hashed_bytes, 16)

    def test_seed_and_native_phase_still_hash_independently_inside_read_scope(self):
        with planning._planning_scope() as scope:
            current_inputs.read_file(self.path)
            held = scope.held[self.path][0]
            def retain(path, handle, reference):
                self.assertEqual(path, self.path)
                self.assertNotEqual(handle, held)
                self.api.verify_path(handle, path)
                self.assertEqual(reference["sha256"], hashlib.sha256(b"original").hexdigest())
            phase = SimpleNamespace(closed=False, retain=Mock(side_effect=retain))
            with patch.object(paid, "full_hash", wraps=paid.full_hash) as complete:
                seed = paid.Reader(self.root, seeding=True)
                seed.read(self.path)
                native = paid.Reader(self.root)
                native.phase_guards = phase
                native.read(self.path)
            self.assertEqual(complete.call_count, 2)
            phase.retain.assert_called_once()
            self.assertEqual((seed.retained_reads, native.retained_reads), (0, 0))
            self.assertEqual((seed.hashed_bytes, native.hashed_bytes), (8, 8))
            self.assertEqual(scope.stats["content_hashes"], 1)

    def test_current_reader_blocks_write_hardlink_replace_and_rename_until_close(self):
        alias = self.root / "alias"
        os.link(self.path, alias)
        replacement = self.root / "replacement"
        replacement.write_bytes(b"modified")
        with planning._planning_scope() as scope:
            original = paid.Reader(self.root).read(self.path)
            for path in (self.path, alias):
                with self.subTest(path=path), self.assertRaises(OSError):
                    path.write_bytes(b"modified")
            with self.assertRaises(OSError):
                os.replace(replacement, self.path)
            with self.assertRaises(OSError):
                self.path.rename(self.root / "renamed")
            self.assertEqual(paid.Reader(self.root).read(self.path), original)
        self.assertTrue(scope.closed)
        os.replace(replacement, self.path)
        self.assertNotEqual(paid.Reader(self.root).read(self.path)["sha256"], original["sha256"])


@unittest.skipUnless(os.name == "nt", "requires Windows NTFS")
class NativePhaseGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.pinned = self.root / "pinned"
        self.sample = self.root / ".lake/imports/paid.olean"
        self.core = self.pinned / "lib/lean/A/Core.olean"
        self.runtime = self.pinned / "bin/runtime.dll"
        for path in [self.sample, self.core, self.runtime]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode())
        self.setup = self.root / "setup.json"
        self.setup.write_text(json.dumps({"importArts": {"A": [[str(self.sample)]]}}))
        self.ref = leaf.file_bytes(self.root, self.setup)[1]
        self.empty = self.pinned / "lib/lean/Empty"
        self.empty.mkdir()
        self.batch = paid.NativePhaseGuards(self.root, self.pinned, self.ref)
        self.addCleanup(self.batch.close)

    def phase(self, name, parent=None):
        token = producer._paid_map_context.set((name, "Example"))
        try:
            with producer._phase_guard_scope(self.batch), patch.object(producer, "_paid_change_reader", return_value=paid), \
                    patch.object(paid, "trusted_reader", side_effect=lambda root: paid.Reader(root)) as reader:
                result = producer.artifact_map_digest(self.root, self.setup, self.pinned, reference=self.ref, parent=parent)
            return result, reader.call_count
        finally:
            producer._paid_map_context.reset(token)

    def fast_parent(self):
        complete, _ = self.phase("prepare")
        return {"module":"Other.New", "historical_complete_map":complete}

    def test_unchanged_receipt_skips_every_artifact_and_pinned_directory(self):
        self.assertIsNotNone(self.batch.window)
        parent = self.fast_parent()
        before,_ = self.phase("prepare",parent)
        n = self.batch.directory_scans
        after,_ = self.phase("finish",parent)
        self.assertEqual((after,self.batch.memo_hits,self.batch.warm_hits,self.batch.directory_scans),
                         (before,1,0,n))

    def test_wrong_parent_cannot_use_quiet_window(self):
        parent = self.fast_parent()
        before,_ = self.phase("prepare",parent)
        with self.assertRaisesRegex(ValueError,"NATIVE_PARENT_INPUTS_CHANGED"):
            self.phase("finish",dict(parent,historical_complete_map=dict(before,bytes=1)))
        self.assertEqual(self.batch.memo_hits,0)

    def test_lost_epoch_forces_retained_byte_replay(self):
        parent = self.fast_parent()
        before,_ = self.phase("prepare",parent)
        window = self.batch.window
        epoch,floor,end = window.state()
        with patch.object(window,"state",return_value=(epoch+1,floor,end)):
            after,_ = self.phase("finish",parent)
        self.assertEqual((after,self.batch.memo_hits,self.batch.warm_hits),(before,0,3))

    def test_transient_namespace_change_forbids_fast_receipt(self):
        parent = self.fast_parent()
        self.phase("prepare",parent)
        new = self.pinned / "lib/lean/EmptyDirectory"
        new.mkdir()
        new.rmdir()
        with self.assertRaisesRegex(ValueError,"NAMESPACE_CHANGED|TRACKED_JOURNAL_CHANGE"):
            self.phase("finish",parent)
        self.assertEqual(self.batch.memo_hits,0)

    def test_real_journal_independently_rejects_pinned_namespace_change(self):
        parent = self.fast_parent()
        self.phase("prepare",parent)
        new = self.empty / "Added.olean"
        new.write_bytes(b"unexpected")
        new.unlink()
        # Isolate the second, independent signal from the normal notification.
        with patch.object(self.batch,"check_clean"):
            with self.assertRaisesRegex(ValueError,"TRACKED_JOURNAL_CHANGE"):
                self.phase("finish",parent)

    def test_corrupt_live_receipt_is_rejected(self):
        parent = self.fast_parent()
        self.phase("prepare",parent)
        self.batch.memo[1]["sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError,"INMEMORY_RECEIPT_CHANGE"):
            self.phase("finish",parent)

    def test_renamed_existing_directory_is_not_a_clean_namespace(self):
        parent = self.fast_parent()
        self.phase("prepare",parent)
        temporary = self.empty.with_name("Renamed")
        self.empty.rename(temporary)
        temporary.rename(self.empty)
        with self.assertRaisesRegex(ValueError,"NAMESPACE_CHANGED|TRACKED_JOURNAL_CHANGE"):
            self.phase("finish",parent)

    def test_finite_external_readers_under_same_owner(self):
        import subprocess
        import sys
        import build_resources
        parent = self.fast_parent()
        before,_ = self.phase("prepare",parent)
        for _ in range(3):
            child = subprocess.run([sys.executable,"-I","-B","-c",
                "from pathlib import Path; import sys; print(Path(sys.argv[1]).read_bytes().hex())",
                str(self.sample)], capture_output=True, check=True, timeout=8,
                **build_resources.hidden_process_options())
            self.assertEqual(bytes.fromhex(child.stdout.decode()),self.sample.name.encode())
            result,_ = self.phase("finish",parent)
            self.assertEqual(result,before)
        self.assertEqual(self.batch.memo_hits,3)

    def test_real_canonical_stream_and_denied_writer(self):
        before, cold = self.phase("prepare")
        with self.assertRaises(OSError):
            self.sample.open("r+b")
        after, warm = self.phase("finish")
        self.assertEqual((before, cold, warm, self.batch.warm_hits), (after, 1, 0, 3))
        self.assertEqual(self.batch.metrics()["retained_handles"], 3)
        self.batch.close()
        with self.sample.open("r+b") as writer:
            writer.write(b"x")
        with self.assertRaisesRegex(ValueError, "NO_LIVE_OWNER"):
            self.batch.read(self.sample)

    def test_unlinked_new_core_entry_blocks_even_after_restoration(self):
        self.phase("prepare")
        new = self.core.with_name("Added.olean")
        new.write_bytes(b"unexpected")
        new.unlink()
        with self.assertRaisesRegex(ValueError, "NAMESPACE_CHANGED"):
            self.phase("finish")

    def test_unrelated_setup_authority_cannot_consume_live_batch(self):
        self.phase("prepare")
        alt = self.root / "other.json"
        other = self.root / ".lake/imports/other.olean"
        other.write_bytes(b"another")
        alt.write_text(json.dumps({"importArts": {"Other": [[str(other)]]}}))
        ref = leaf.file_bytes(self.root, alt)[1]
        token = producer._paid_map_context.set(("finish", "Other"))
        try:
            with producer._phase_guard_scope(self.batch), patch.object(producer, "_paid_change_reader", return_value=paid), \
                    patch.object(paid, "trusted_reader", side_effect=lambda root: paid.Reader(root)) as reader:
                result = producer.artifact_map_digest(self.root, alt, self.pinned, reference=ref)
            self.assertEqual((result["files"], reader.call_count, self.batch.warm_hits), (3, 1, 0))
        finally:
            producer._paid_map_context.reset(token)

    def test_writer_mapping_prevents_cold_acquisition_and_handles_release(self):
        with self.sample.open("r+b") as writer:
            view = mmap.mmap(writer.fileno(), 0, access=mmap.ACCESS_WRITE)
        try:
            with self.assertRaises(OSError):
                self.phase("prepare")
        finally:
            view.close()
        self.batch.close()
        with self.sample.open("r+b") as writer:
            writer.write(b"x")


if __name__ == "__main__":
    unittest.main()
