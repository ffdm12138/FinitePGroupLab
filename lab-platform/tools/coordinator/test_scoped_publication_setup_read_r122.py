from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import mmap
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import theorem_tree_leaf as original
import scoped_publication_setup_read_r122 as setup


@unittest.skipUnless(os.name == "nt", "NTFS fixture")
class SetupReadTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.raw = b'{"private_fixture":"original"}\n'*1024
        self.paths = [self.root/".coord/build_exit/B-HISTORY.module.setup.json",
                      self.root/".lake/build/ir/FinitePGroups/Example.setup.json"]
        for path in self.paths:
            path.parent.mkdir(parents=True)
            path.write_bytes(self.raw)

    def test_original_sources_two_shapes_retain_and_mutable_return_values(self):
        self.assertEqual(hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest(),setup._ORIGINAL_LEAF)
        before = [original.file_bytes(self.root,p,retain=True) for p in self.paths]
        with setup.held_setup_scope(self.root) as owner:
            for p,(content,ref) in zip(self.paths,before):
                returned,binding = setup.setup_file_bytes(self.root,p)
                self.assertIsNone(returned)
                self.assertEqual(binding,ref)
                binding["sha256"] = "0"*64
                self.assertEqual(setup.setup_bound(self.root,ref,retain=True,limit=len(content)),content)
                self.assertIsNone(setup.setup_bound(self.root,ref))
            self.assertEqual(owner.verify_for_commit()["physical_reads"],2)
            self.assertEqual(owner.stats["cache_hits"],4)
            self.assertEqual(owner.stats["physical_bytes"],sum(len(i[0]) for i in before))
        self.assertTrue(owner.closed)
        self.assertEqual((owner.retained,len(owner.files),len(owner.dirs)),(0,0,0))

    def test_outside_foreign_root_context_limit_and_unsupported_paths_use_original(self):
        p=self.paths[0]
        raw,ref=original.file_bytes(self.root,p,retain=True)
        other=self.root/"foreign";other.mkdir()
        non_setup=self.root/"ordinary.setup.json";non_setup.write_bytes(self.raw)
        with patch.object(original,"file_bytes",wraps=original.file_bytes) as normal:
            self.assertEqual(setup.setup_file_bytes(self.root,p,retain=True),(raw,ref))
            with setup.held_setup_scope(self.root) as scope:
                self.assertEqual(setup.setup_file_bytes(other,p,retain=True)[0],raw)
                self.assertEqual(setup.setup_file_bytes(self.root,non_setup,retain=True)[0],raw)
                with ThreadPoolExecutor(max_workers=1) as executor:
                    self.assertEqual(executor.submit(setup.setup_file_bytes,self.root,p).result()[1],ref)
                self.assertEqual(scope.stats["physical_reads"],0)
                self.assertEqual(normal.call_count,4)
                self.assertEqual(setup.setup_bound(self.root,ref,retain=True),raw)
                with self.assertRaisesRegex(ValueError,"FILE_SIZE"):
                    setup.setup_bound(self.root,ref,limit=len(raw)-1)
                with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):
                    scope.verify_for_commit()

    def test_nested_scope_shares_exact_owner_and_another_root_cannot_use_it(self):
        p=self.paths[0];other=self.root/"other";other.mkdir()
        counter=[]
        callback=lambda:counter.append(1)
        with setup.held_setup_scope(self.root,check_budget=callback) as first:
            setup.setup_file_bytes(self.root,p)
            with setup.held_setup_scope(self.root,check_budget=callback) as nested:
                self.assertIs(nested,first)
                setup.setup_file_bytes(self.root,p)
            with setup.held_setup_scope(other) as second:
                self.assertIsNot(second,first)
                with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):
                    first.verify_for_commit()
            with self.assertRaisesRegex(ValueError,"RESOURCE_OWNER_CHANGED"):
                with setup.held_setup_scope(self.root,check_budget=lambda:None):pass
            self.assertEqual(first.verify_for_commit()["cache_hits"],1)
        self.assertGreater(len(counter),2)
        with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):
            first.verify_for_commit()

    def test_live_writer_and_writable_mapping_through_hardlink_are_refused(self):
        p=self.paths[0];alias=self.root/"alias.bin";os.link(p,alias)
        with alias.open("r+b") as writable:
            view=mmap.mmap(writable.fileno(),0,access=mmap.ACCESS_WRITE)
        try:
            with setup.held_setup_scope(self.root) as owner:
                with self.assertRaises(OSError):setup.setup_file_bytes(self.root,p)
                with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):owner.verify_for_commit()
        finally:view.close()
        with setup.held_setup_scope(self.root) as owner:
            setup.setup_file_bytes(self.root,p)
            with self.assertRaises(OSError):alias.open("r+b").close()
            replacement=self.root/"replacement";replacement.write_bytes(self.raw)
            with self.assertRaises(OSError):os.replace(replacement,p)
            with self.assertRaises(OSError):p.parent.rename(p.parent.with_name("elsewhere"))
            owner.verify_for_commit()
        before=p.stat()
        changed=b"x"*len(self.raw);p.write_bytes(changed);os.utime(p,ns=(before.st_atime_ns,before.st_mtime_ns))
        with setup.held_setup_scope(self.root):
            self.assertEqual(setup.setup_file_bytes(self.root,p,retain=True)[0],changed)

    def test_bounds_preserve_full_original_bytes_and_dense_scope_is_released(self):
        p,q=self.paths
        with patch.object(setup,"_MAX_FILES",1), patch.object(original,"file_bytes",wraps=original.file_bytes) as cold:
            with setup.held_setup_scope(self.root) as scope:
                setup.setup_file_bytes(self.root,p)
                self.assertEqual(setup.setup_file_bytes(self.root,q,retain=True)[0],self.raw)
                self.assertEqual((scope.stats["held_files"],scope.stats["fallbacks"],cold.call_count),(1,1,1))
        for limit in ("_MAX_RETAINED","_MAX_FILE"):
            with patch.object(setup,limit,1),setup.held_setup_scope(self.root) as scope:
                self.assertEqual(setup.setup_file_bytes(self.root,p,retain=True)[0],self.raw)
                self.assertEqual((scope.stats["held_files"],scope.stats["fallbacks"]),(0,1))
        with patch.object(setup,"_headroom",return_value=False),setup.held_setup_scope(self.root) as scope:
            self.assertEqual(setup.setup_file_bytes(self.root,p,retain=True)[0],self.raw)
            self.assertFalse(scope.files)

    def test_exact_reference_negative_and_source_drift_refuse_commit(self):
        p=self.paths[0];_,ref=original.file_bytes(self.root,p)
        with setup.held_setup_scope(self.root) as scope:
            setup.setup_file_bytes(self.root,p)
            with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):
                setup.setup_bound(self.root,dict(ref,sha256="0"*64),retain=True)
            with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):scope.verify_for_commit()
        with setup.held_setup_scope(self.root) as scope:
            setup.setup_file_bytes(self.root,p)
            with patch.object(setup,"_SELF_AT_IMPORT","0"*64):
                with self.assertRaisesRegex(ValueError,"SOURCE_CHANGED"):scope.verify_for_commit()
            with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):scope.verify_for_commit()

    def test_same_size_preserved_timestamp_replacement_between_original_stat_and_handle_is_refused(self):
        p=self.paths[0]
        before=p.stat()
        replacement=self.root/"racing-replacement"
        replacement.write_bytes(b"z"*before.st_size)
        os.utime(replacement,ns=(before.st_atime_ns,before.st_mtime_ns))
        with setup.held_setup_scope(self.root) as scope:
            guarded=scope.api.guarded
            def replace_and_open(path):
                os.replace(replacement,path)
                return guarded(path)
            with patch.object(scope.api,"guarded",side_effect=replace_and_open):
                with self.assertRaisesRegex(ValueError,"OPEN_RACE"):
                    setup.setup_file_bytes(self.root,p)
            self.assertEqual(scope.stats["physical_bytes"],0)
            with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):
                scope.verify_for_commit()

    def test_directory_junction_and_lexical_parent_are_not_trusted_as_setup(self):
        import subprocess
        p=self.paths[0];former=p.parent.with_name("detached-build-exit")
        p.parent.rename(former)
        cmd=os.environ.get("ComSpec","cmd.exe")
        out=subprocess.run([cmd,"/d","/c","mklink","/J",str(p.parent),str(former)],capture_output=True,timeout=8)
        self.assertEqual(out.returncode,0,out.stderr)
        try:
            with setup.held_setup_scope(self.root):
                with self.assertRaises((OSError,ValueError)):
                    setup.setup_file_bytes(self.root,p)
        finally:
            os.rmdir(p.parent)
            former.rename(p.parent)
        q=self.paths[1]
        with setup.held_setup_scope(self.root):
            with self.assertRaisesRegex(ValueError,"PLAIN_PATH"):
                setup.setup_file_bytes(self.root,q.parent/".."/q.parent.name/q.name)
