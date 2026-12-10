from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
import hashlib
import mmap
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zlib

import scoped_publication_parent_inputs_r122 as new
import theorem_tree_leaf as original


@unittest.skipUnless(os.name=="nt","native fixed NTFS volume required")
class ParentInputTest(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.raw=b'{"module":"FinitePGroups.Example","artifact":"bits"}\n'*4096
        self.setup1=self.put(".coord/build_exit/B-20261119T112227Z-11223344.module.setup.json",self.raw)
        self.setup2=self.put(".lake/build/ir/FinitePGroups/Example.setup.json",self.raw)
        self.output=self.put(".lake/build/lib/lean/FinitePGroups/Example.olean",self.raw)
        self.stage=self.put(".coord/fresh_artifacts/B-20261119T112227Z-11223344/FinitePGroups/Example.olean",self.raw)
        self.private=self.put(".lake/packages/mathlib/.lake/build/lib/lean/Mathlib/Example.olean.private",self.raw)
        self.server=self.put(".lake/packages/mathlib/.lake/build/lib/lean/Mathlib/Example.olean.server",self.raw)

    def put(self,name,raw):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);return p

    def test_exact_original_returns_and_digest_without_retained_bytes(self):
        with new.held_parent_input_scope(self.root) as w:
            for p in (self.setup1,self.setup2,self.output,self.stage,self.private,self.server):
                expected=original.file_bytes(self.root,p)
                self.assertEqual(new.parent_file_bytes(self.root,p),expected)
                self.assertEqual(new.parent_file_bytes(self.root,p),expected)
            self.assertFalse(w.blobs)
            self.assertEqual(w.retained,0)
            summary=w.verify_for_commit()
            self.assertEqual((summary['held_setup'],summary['held_output'],summary['physical_reads'],summary['digest_hits']),(2,4,6,6))
        self.assertTrue(w.closed)

    def test_dedup_requires_both_handles_and_digest_never_inflates(self):
        with new.held_parent_input_scope(self.root) as w:
            for p in (self.setup1,self.setup2):
                _,ref=original.file_bytes(self.root,p)
                self.assertEqual(new.parent_bound(self.root,ref,retain=True),self.raw)
            self.assertEqual((len(w.files),len(w.blobs),w.stats['content_shares']),(2,1,1))
            self.assertLess(w.retained,len(self.raw)//4)
            with patch.object(w,"_materialize",side_effect=AssertionError("digest inflated")):
                self.assertIsNone(new.parent_file_bytes(self.root,self.setup2)[0])
            raw,ref=new.parent_file_bytes(self.root,self.setup2,retain=True)
            self.assertEqual(raw,self.raw)
            ref['sha256']="0"*64
            self.assertEqual(new.parent_file_bytes(self.root,self.setup1)[1]['sha256'],hashlib.sha256(raw).hexdigest())
            self.assertEqual(w.verify_for_commit()['compressed_hits'],1)

    def test_signed_first_digest_saves_original_content_and_keeps_plain_api(self):
        expected,ref=original.file_bytes(self.root,self.setup1,retain=True)
        with new.held_parent_input_scope(self.root) as owner:
            self.assertIsNone(new.parent_bound(self.root,ref,retain=False))
            self.assertEqual((owner.stats["physical_reads"],owner.stats["first_digest_encodings"]),(1,1))
            self.assertEqual(owner.stats["first_digest_input_bytes"],len(expected))
            self.assertTrue(owner.speculative)
            self.assertEqual(new.parent_bound(self.root,ref,retain=True),expected)
            self.assertFalse(owner.speculative)
            self.assertEqual(owner.stats["physical_reads"],1)
            self.assertEqual(owner.verify_for_commit()["compressed_hits"],1)

    def test_unbound_ir_and_output_digests_do_not_speculate(self):
        with new.held_parent_input_scope(self.root) as owner:
            new.parent_file_bytes(self.root,self.setup1)
            for p in (self.setup2,self.output,self.stage,self.private,self.server):
                _,ref=original.file_bytes(self.root,p)
                self.assertIsNone(new.parent_bound(self.root,ref))
            self.assertEqual(owner.retained,0)
            self.assertEqual(owner.verify_for_commit()["first_digest_encodings"],0)

    def test_optional_headroom_codec_failure_and_incompressible_setup_leave_guard(self):
        class FailedEncoder:
            def compress(self,raw):
                raise MemoryError("private fixture codec allocation failure")
        _,ref=original.file_bytes(self.root,self.setup1)
        for reason in ("headroom","codec","cold_budget"):
            with self.subTest(reason=reason),new.held_parent_input_scope(self.root) as owner:
                if reason=="headroom":
                    restrict=patch.object(new.guards,"_headroom",side_effect=lambda n:n<=2*new._CHUNK)
                elif reason=="codec":
                    restrict=patch.object(new.zlib,"compressobj",return_value=FailedEncoder())
                else:
                    restrict=patch.object(new,"_MAX_MEMORY",2*new._CHUNK)
                with restrict:
                    self.assertIsNone(new.parent_bound(self.root,ref))
                self.assertEqual((owner.retained,owner.stats["first_digest_encoding_declines"]),(0,1))
                self.assertIn(self.setup1,owner.files)
                self.assertEqual(new.parent_bound(self.root,ref,retain=True),self.raw)
                self.assertEqual(owner.verify_for_commit()["retained_rereads"],1)
        self.setup1.write_bytes(os.urandom(160<<10))
        _,different=original.file_bytes(self.root,self.setup1)
        with new.held_parent_input_scope(self.root) as owner:
            new.parent_bound(self.root,different)
            self.assertEqual(owner.verify_for_commit()["first_digest_encodings"],0)
            self.assertEqual(owner.retained,0)

    def test_optional_eviction_preserves_requested_content_and_all_witnesses(self):
        out=self.put(".lake/build/lib/lean/FinitePGroups/Paid.olean",os.urandom(315<<10))
        _,ref=original.file_bytes(self.root,self.setup1)
        with new.held_parent_input_scope(self.root) as owner:
            raw,oref=new.parent_file_bytes(self.root,out,retain=True)
            new.parent_bound(self.root,ref)
            self.assertEqual(len(owner.speculative),1)
            required=2*new._CHUNK
            with patch.object(new,"_MAX_MEMORY",len(raw)+required):
                self.assertTrue(owner._space(required))
            self.assertFalse(owner.speculative)
            self.assertEqual(len(owner.files),2)
            self.assertIn((len(raw),oref["sha256"]),owner.blobs)
            self.assertEqual(new.parent_bound(self.root,ref,retain=True),self.raw)
            self.assertEqual(owner.verify_for_commit()["speculative_evictions"],1)

    def test_wrong_full_reference_and_corrupt_speculative_bytes_refuse(self):
        _,ref=original.file_bytes(self.root,self.setup1)
        with new.held_parent_input_scope(self.root) as owner:
            with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):
                new.parent_bound(self.root,dict(ref,sha256="e"*64))
            self.assertFalse(owner.speculative)
            with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):owner.verify_for_commit()
        with new.held_parent_input_scope(self.root) as owner:
            new.parent_bound(self.root,ref)
            key,=owner.speculative
            owner.blobs[key]=(True,zlib.compress(b"X"*ref["bytes"]))
            with self.assertRaisesRegex(ValueError,"CONTENT_BINDING"):
                new.parent_bound(self.root,ref,retain=True)
            with self.assertRaisesRegex(ValueError,"SCOPE_LOST"):owner.verify_for_commit()

    def test_raw_eviction_never_discards_digest_or_releases_guard(self):
        a=self.put(".lake/build/lib/lean/FinitePGroups/First.olean",os.urandom(170<<10))
        b=self.put(".lake/build/lib/lean/FinitePGroups/Second.olean",os.urandom(170<<10))
        with patch.object(new,'_MAX_MEMORY',480<<10),new.held_parent_input_scope(self.root) as w:
            for p in (a,b):
                self.assertEqual(new.parent_file_bytes(self.root,p,retain=True)[0],p.read_bytes())
            self.assertEqual((len(w.files),len(w.blobs),w.stats['evictions']),(2,1,1))
            self.assertEqual(new.parent_file_bytes(self.root,a)[1],original.file_bytes(self.root,a)[1])
            self.assertEqual(new.parent_file_bytes(self.root,a,retain=True)[0],a.read_bytes())
            self.assertEqual(w.stats['retained_rereads'],1)
            with self.assertRaises(OSError):a.open("r+b").close()
            self.assertLessEqual(w.verify_for_commit()['peak_managed_bytes'],480<<10)

    def test_corrupt_swapped_truncated_and_trailing_compressed_values(self):
        for label in ("swapped","truncated","trailing","oversized"):
            with self.subTest(label=label),new.held_parent_input_scope(self.root) as w:
                new.parent_file_bytes(self.root,self.setup1,retain=True)
                key,=w.blobs
                encoded,held=w.blobs[key];self.assertTrue(encoded)
                bad={"swapped":zlib.compress(b"x"*len(self.raw)),"truncated":held[:-1],
                     "trailing":held+b"garbage","oversized":zlib.compress(self.raw*3)}[label]
                w.blobs[key]=(True,bad)
                with self.assertRaises((ValueError,zlib.error)):
                    new.parent_file_bytes(self.root,self.setup1,retain=True)
                with self.assertRaisesRegex(ValueError,'SCOPE_LOST'):
                    w.verify_for_commit()

    def test_full_handle_cap_and_sources_outside_exact_normal_shapes_use_cold_reads(self):
        rejected=[self.put("wrong/Any.olean",b"old"),self.put(".coord/fresh_artifacts/FORGED/FinitePGroups/E.olean",b"old"),
            self.put(".lake/packages/unknown/.lake/build/lib/lean/Mathlib/E.olean",b"old")]
        with patch.object(new,'_MAX_FILES',1),new.held_parent_input_scope(self.root) as w,patch.object(original,'file_bytes',wraps=original.file_bytes) as cold:
            new.parent_file_bytes(self.root,self.output)
            new.parent_file_bytes(self.root,self.server)
            for p in rejected:new.parent_file_bytes(self.root,p)
            self.assertEqual(cold.call_count,4)
            self.assertEqual(w.verify_for_commit()['fallbacks'],1)
        with new.held_parent_input_scope(self.root) as w:
            absent=self.output.with_name("Missing.olean.private")
            with self.assertRaises(FileNotFoundError):new.parent_file_bytes(self.root,absent)
            self.assertNotIn(absent,w.files)
        absent.write_bytes(b"new receipt")
        with new.held_parent_input_scope(self.root):
            self.assertEqual(new.parent_file_bytes(self.root,absent,retain=True)[0],b"new receipt")

    def test_measured_classes_keep_independent_finite_file_slots(self):
        with new.held_parent_input_scope(self.root) as owner:
            for i in range(new._MAX_OUTPUT):
                p=self.put(f".lake/build/lib/lean/FinitePGroups/RealOutput{i}.olean",bytes([i%256]))
                new.parent_file_bytes(self.root,p)
            extra=self.put(".lake/build/lib/lean/FinitePGroups/NextOutput.olean",b"mutable")
            first_ref=new.parent_file_bytes(self.root,extra)[1]
            self.assertNotIn(extra,owner.files)
            extra.write_bytes(b"changed")
            self.assertNotEqual(new.parent_file_bytes(self.root,extra)[1],first_ref)
            for i in range(new._MAX_SETUP):
                p=self.put(f".coord/build_exit/B-20261119T112227Z-{i:08x}.module.setup.json",self.raw[:128])
                new.parent_file_bytes(self.root,p)
            extra_setup=self.put(".lake/build/ir/FinitePGroups/Next.setup.json",b"next")
            new.parent_file_bytes(self.root,extra_setup)
            with self.assertRaises(OSError):p.open("r+b").close()
            counts=owner.verify_for_commit()
            self.assertEqual((counts["held_setup"],counts["held_output"],counts["held_files"]),
                             (64,192,256))
            self.assertEqual(counts["cold_fallbacks"],{"output_handle_bound":2,"setup_handle_bound":1})
            self.assertEqual(counts["retained_content_bytes"],0)
            self.assertLessEqual(counts["peak_managed_bytes"],64<<20)
        self.assertTrue(owner.closed)

    def test_directory_exhaustion_keeps_existing_handle_and_cold_read(self):
        with new.held_parent_input_scope(self.root) as owner:
            new.parent_file_bytes(self.root,self.output)
            n=len(owner.dirs)
            with patch.object(new,"_MAX_DIRS",n):
                expected=original.file_bytes(self.root,self.stage)
                self.assertEqual(new.parent_file_bytes(self.root,self.stage),expected)
                self.assertNotIn(self.stage,owner.files)
                self.assertLessEqual(len(owner.dirs),n)
                with self.assertRaises(OSError):self.output.open("r+b").close()
                self.assertEqual(owner.verify_for_commit()["cold_fallbacks"],{"directory_bound":1})

    def test_raw_fallback_accounts_for_join_without_releasing_guards(self):
        first=self.put(".lake/build/lib/lean/FinitePGroups/A.olean",os.urandom(700<<10))
        second=self.put(".lake/build/lib/lean/FinitePGroups/B.olean",os.urandom(600<<10))
        large=self.put(".lake/build/lib/lean/FinitePGroups/C.olean",b"c"*(1<<20))
        with patch.object(new,'_MAX_MEMORY',2<<20),patch.object(new,'_MAX_FILES',1),new.held_parent_input_scope(self.root) as w:
            new.parent_file_bytes(self.root,first,retain=True)
            expected=original.file_bytes(self.root,second,retain=True)
            self.assertEqual(new.parent_file_bytes(self.root,second,retain=True),expected)
            self.assertEqual((w.stats['evictions'],w.retained,len(w.files)),(1,0,1))
            self.assertEqual(w.verify_for_commit()['peak_managed_bytes'],(2*600+512)<<10)
            with self.assertRaises(OSError):first.open("r+b").close()
            with patch.object(original,'file_bytes',wraps=original.file_bytes) as attempted:
                with self.assertRaisesRegex(ValueError,'COLD_READ_RESERVE'):
                    new.parent_file_bytes(self.root,large,retain=True)
                attempted.assert_not_called()
            with self.assertRaisesRegex(ValueError,'SCOPE_LOST'):w.verify_for_commit()

    def test_growth_before_historical_cold_open_cannot_exceed_reserved_size(self):
        old=original.file_bytes
        def changed(root,path,*,retain,limit):
            self.assertEqual(limit,len(self.raw))
            path.write_bytes(self.raw+b"larger")
            return old(root,path,retain=retain,limit=limit)
        with patch.object(new,'_MAX_FILES',0),patch.object(original,'file_bytes',side_effect=changed),new.held_parent_input_scope(self.root) as w:
            with self.assertRaisesRegex(ValueError,'FILE_SIZE'):
                new.parent_file_bytes(self.root,self.output,retain=True)
            self.assertFalse(w.files)
            with self.assertRaisesRegex(ValueError,'SCOPE_LOST'):w.verify_for_commit()

    def test_hardlink_mapping_scope_exit_and_wrong_thread(self):
        alias=self.root/"alias";os.link(self.output,alias)
        with alias.open("r+b") as stream:view=mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_WRITE)
        try:
            with new.held_parent_input_scope(self.root) as w:
                with self.assertRaises(OSError):new.parent_file_bytes(self.root,self.output)
                with self.assertRaisesRegex(ValueError,'SCOPE_LOST'):w.verify_for_commit()
        finally:view.close()
        with new.held_parent_input_scope(self.root) as w:
            new.parent_file_bytes(self.root,self.output)
            with new.held_parent_input_scope(self.root) as nested:self.assertIs(nested,w)
            with ThreadPoolExecutor(max_workers=1) as pool:
                self.assertEqual(pool.submit(new.parent_file_bytes,self.root,self.output).result(),original.file_bytes(self.root,self.output))
                with self.assertRaises(ValueError):pool.submit(w.verify_for_commit).result()
            with self.assertRaises(OSError):alias.open("r+b").close()
        before=self.output.stat();self.output.write_bytes(b"z"*len(self.raw))
        os.utime(self.output,ns=(before.st_atime_ns,before.st_mtime_ns))
        with new.held_parent_input_scope(self.root):
            self.assertEqual(new.parent_file_bytes(self.root,self.output),original.file_bytes(self.root,self.output))

    def test_final_source_and_latched_reserve_are_checked(self):
        calls=[]
        def budget():
            if calls:raise ValueError("resource reserve violated")
        with new.held_parent_input_scope(self.root,check_budget=budget) as w:
            new.parent_file_bytes(self.root,self.setup1,retain=True)
            calls.append("trip")
            with self.assertRaisesRegex(ValueError,'reserve'):w.verify_for_commit()
            calls.clear()
            with self.assertRaisesRegex(ValueError,'SCOPE_LOST'):w.verify_for_commit()
        with new.held_parent_input_scope(self.root) as w,patch.object(new,'_SELF_AT_IMPORT','0'*64):
            with self.assertRaisesRegex(ValueError,'READER_CHANGED'):w.verify_for_commit()

    def test_raw_request_keeps_exact_expected_ref_and_limit(self):
        _,ref=original.file_bytes(self.root,self.setup1)
        with new.held_parent_input_scope(self.root) as w:
            new.parent_bound(self.root,ref,retain=False)
            self.assertIsNone(new.parent_bound(self.root,ref,limit=len(self.raw)))
            self.assertEqual(new.parent_bound(self.root,ref,retain=True),self.raw)
            with self.assertRaisesRegex(ValueError,'FILE_SIZE'):new.parent_bound(self.root,ref,limit=len(self.raw)-1)
            with self.assertRaisesRegex(ValueError,'SCOPE_LOST'):w.verify_for_commit()
        with new.held_parent_input_scope(self.root) as w:
            with self.assertRaisesRegex(ValueError,'REFERENCE_CHANGED'):new.parent_bound(self.root,dict(ref,sha256="0"*64))
            with self.assertRaisesRegex(ValueError,'SCOPE_LOST'):w.verify_for_commit()
