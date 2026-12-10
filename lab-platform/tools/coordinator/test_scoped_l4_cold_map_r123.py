"""Exercise the leaf, directory namespace, and original fallback on real NTFS handles."""
from contextlib import contextmanager
import hashlib
import mmap
import os
from pathlib import Path
import subprocess
import time
import unittest
from unittest.mock import patch

import scoped_l4_cold_map_r123 as candidate
import scoped_paid_windows_change_bindings_r12 as paid
import test_bounded_paid_input_batch_r122 as fixtures


@unittest.skipUnless(os.name=="nt", "requires native NTFS")
class ColdMapTests(unittest.TestCase):
    def setUp(self):
        self.example = fixtures.SharedInputs()
        self.example.setUp()
        self.addCleanup(self.example.doCleanups)
        self.root = self.example.root
        self.a, self.b = self.example.a, self.example.b

    def make(self):
        batch=fixtures.batch
        maps=candidate.maps_for(self.root,time.monotonic()+60)
        self.addCleanup(maps.close)
        maps.guard=paid.NativePhaseGuards(self.root,self.example.pinned,self.example.first,3<<30)
        self.assertIsNotNone(maps.guard.window)
        maps.cold=paid.Reader(self.root)
        maps.file_guard=batch.SeparateFileObject(maps.guard)
        maps.cold.phase_guards=maps.file_guard
        return maps

    @contextmanager
    def selected(self, maps):
        token=fixtures.batch.READER.set(maps)
        try:
            yield
        finally:
            fixtures.batch.READER.reset(token)

    def test_expired_ref_hashes_real_bytes_once_and_does_not_ask_per_file_usn(self):
        maps=self.make()
        win=maps.guard.window
        epoch,floor,_=win.state()
        self.assertGreater(floor,2)
        name=self.a.relative_to(self.root).as_posix()
        maps.cold.paid[name]={"identity":[win.volume.hex(),"00"*16,epoch,1],
                              "checkpoint":2,"sha256":"f"*64,"bytes":self.a.stat().st_size}
        with self.selected(maps), patch.object(maps.cold.api,"status",side_effect=AssertionError("redundant USN")):
            a=maps.read(self.a); b=maps.read(self.b)
            self.assertEqual(a["sha256"],hashlib.sha256(self.a.read_bytes()).hexdigest())
            self.assertEqual(b["sha256"],hashlib.sha256(self.b.read_bytes()).hexdigest())
            self.assertEqual(maps.read(self.a),a)
            self.assertEqual((maps.expired_full_hashes,maps.absent_full_hashes,maps.hits),(1,1,1))
            self.assertEqual(maps.cold.hashed_bytes,a["bytes"]+b["bytes"])
            self.assertEqual(len(maps.parents.handles),1)
            maps.parents.verify();maps.check()

    def test_unheld_token_hashes_content_and_only_seeding_uses_status(self):
        maps=self.make(); win=maps.guard.window;epoch,floor,end=win.state()
        name=self.a.relative_to(self.root).as_posix()
        maps.cold.paid[name]={"identity":[win.volume.hex(),"00"*16,epoch,1],
                              "checkpoint":end,"sha256":"f"*64,"bytes":2}
        with self.selected(maps), patch.object(maps.cold.api,"status",wraps=maps.cold.api.status) as status:
            result=maps.read(self.a)
            self.assertEqual(result["sha256"],hashlib.sha256(self.a.read_bytes()).hexdigest())
            self.assertEqual(maps.cold.hashed_bytes,self.a.stat().st_size)
            self.assertEqual(status.call_count,0)
            maps.cold.seeding=True
            maps.read(self.b)
            self.assertGreater(status.call_count,0)
            self.assertEqual((maps.expired_full_hashes,maps.absent_full_hashes),(0,0))

    def test_dirty_surviving_writable_view_and_alias_refuse(self):
        link=self.a.with_name("alias.olean"); os.link(self.a,link)
        maps=self.make()
        with link.open("r+b") as stream:
            view=mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_WRITE)
        with view,self.selected(maps):
            view[0]=88
            with self.assertRaises(OSError):maps.read(self.a)
            self.assertNotIn(str(self.a),maps.guard.handles)

    def test_junction_and_existing_parent_rename_are_refused(self):
        alias=self.a.parent.parent/"Junction"
        subprocess.run(["cmd.exe","/d","/c","mklink","/J",str(alias),str(self.a.parent)],
                       check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       creationflags=subprocess.CREATE_NO_WINDOW)
        self.addCleanup(lambda: os.rmdir(alias) if alias.exists() else None)
        maps=self.make()
        with self.selected(maps):
            maps.read(self.a)
            with self.assertRaises((ValueError,OSError)):
                maps.read(alias / self.b.name)
            with self.assertRaises(OSError):
                self.a.parent.rename(self.a.parent.with_name("replaced"))
            maps.parents.verify(); maps.check()
        maps.close()
        self.assertEqual(maps.parents,None)

    def test_unrelated_namespace_change_or_journal_gap_cannot_release_cached_maps(self):
        maps=self.make()
        with self.selected(maps):
            maps.read(self.a)
            self.b.with_name("added.olean").write_bytes(b"namespace mutation")
            with self.assertRaisesRegex(ValueError,"NAMESPACE_CHANGED|JOURNAL"):
                maps.check()
        maps.close()
        maps=self.make()
        with self.selected(maps),patch.object(maps.guard.window,"prove",return_value=False):
            maps.read(self.a)
            with self.assertRaisesRegex(ValueError,"JOURNAL_UNPROVED"):
                maps.check()

    def test_grandparent_rename_roundtrip_or_native_refusal(self):
        top=self.root/".lake"/"Nested"
        file=top/"Inner"/"proof.olean"
        file.parent.mkdir(parents=True);file.write_bytes(b"proof")
        maps=self.make()
        with self.selected(maps):
            maps.read(file)
            moved=top.with_name("Moved")
            try:
                top.rename(moved)
            except OSError as exc:
                self.assertIn(exc.winerror,(5,32))
                maps.close()
                top.rename(moved);moved.rename(top)
                return
            moved.rename(top)
            with self.assertRaisesRegex(ValueError,"NAMESPACE_CHANGED|JOURNAL"):
                maps.check()

    def test_normal_adapter_integration_verifies_parent_handles_inside_signoff(self):
        from contextlib import ExitStack
        import transactions
        import performance_resource_scheduling_r122 as scheduling
        e=self.example
        old_result=e.compute(e.first,"prepare")[0]
        # Add only test-owned wrapper metadata used by the formal L4 provider.
        source={"path":"fixture.lean","bytes":1,"sha256":"0"*64}
        inputs=dict(e.inputs,schema="PRIVATE_GUARDED_MAP",derived_setup=e.first)
        original={"setup_snapshot":e.first,"inputs":inputs,"job":{"build_id":"B-A"},
                  "source":source,"artifact_map":old_result}
        check=lambda:None
        with ExitStack() as stack:
            stack.enter_context(patch("core.is_live_repo_root",side_effect=lambda r: Path(r).resolve()==self.root))
            stack.enter_context(patch.object(transactions,"is_live_repo_root",side_effect=lambda r: Path(r).resolve()==self.root))
            stack.enter_context(patch.object(scheduling._ACTIVE_LOCAL,"current",((self.root,"L4","tx"),check),create=True))
            owner=transactions._L4PaidInputs(self.root,"tx",check,stack)
            self.assertIsNotNone(owner.cold_maps)
            result=owner.session.consume("Example",original,e.pinned)
            self.assertEqual(result,old_result)
            parents=owner.cold_maps.parents
            with patch.object(parents,"verify",wraps=parents.verify) as final:
                measurement=owner.verify_for_commit({"transaction_id":"tx"})
            self.assertGreaterEqual(final.call_count,1)
            self.assertEqual(measurement["cold_full_hash"]["unlisted_files_hashed"],3)
            with patch.object(parents,"verify",side_effect=ValueError("directory identity changed")):
                with self.assertRaisesRegex(ValueError,"directory identity changed"):
                    owner.verify_for_commit({"transaction_id":"tx"})
            with patch.object(transactions,"file_sha256",return_value="changed"):
                with self.assertRaisesRegex(ValueError,"L4_COLD_READER_SOURCE_CHANGED"):
                    owner.verify_for_commit({"transaction_id":"tx"})

    def test_existing_provider_sources_required_and_nonproduction_keeps_original(self):
        self.assertIsNone(candidate.install(self.root,object(),{}))
