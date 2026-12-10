"""Signed parent rebinds under a single actual NTFS capture and transaction owner."""
from contextlib import ExitStack
import hashlib
import mmap
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import performance_resource_scheduling_r122 as resources
import scoped_l4_read_snapshot_r122 as scoped
import scoped_leaf_producer_r12 as leaf
import lineage_evidence as lineage
import test_bounded_paid_input_batch_r122 as fixtures


@unittest.skipUnless(os.name == "nt", "requires native NTFS")
class HeldParentTests(unittest.TestCase):
    def setUp(self):
        e = fixtures.SharedInputs()
        e.setUp()
        self.addCleanup(e.doCleanups)
        self.root,self.path = e.root,e.a
        (self.root/"lean-toolchain").write_bytes(b"fixture")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.check = lambda: None
        self.slot = ((self.root,"L4","held-fixture"),self.check)
        self.stack.enter_context(patch.object(resources._ACTIVE_LOCAL,"current",self.slot,create=True))
        self.session = self.stack.enter_context(leaf.paid_l4_scope(self.root,"held-fixture",self.check))
        self.window = self.stack.enter_context(scoped.transaction_evaluation(self.root,"a"*64,check_budget=self.check))
        self.example = e

    def capture(self, *, borrow=False):
        if borrow:
            e = self.example
            expected = e.compute(e.first,"prepare")[0]
            old = {"setup_snapshot":e.first,"inputs":dict(e.inputs,schema="FIXTURE",derived_setup=e.first),
                   "job":{"build_id":"B-A"},"source":{"path":"fixture.lean","bytes":1,"sha256":"0"*64},
                   "artifact_map":expected}
            self.assertEqual(self.session.consume("Example",old,e.pinned),expected)
        ref = lineage.stream_ref(self.root,self.path)
        artifacts = {"A":[ref]}
        observation = {"closure_sha256":"1"*64,"modules":{"A":{"artifacts":[{"path":str(self.path)}]}}}
        current = {"relevant_sha256":"2"*64,"artifacts_by_module":artifacts}
        self.window.keep_archive_capture(observation,current)
        return artifacts

    def rebind(self,artifacts,path=None,binding=None):
        history={"descriptor":{"selected_external_artifacts":[
            {"selection":{"module":"A","path":str(path or self.path)},"binding":binding or artifacts["A"][0]}]}}
        return lineage.current_external_reuse(self.root,history,{"A"},artifacts)

    def test_normal_rebind_native_owned_and_writer(self):
        artifacts=self.capture()
        with patch.object(lineage,"stream_ref",side_effect=AssertionError("reopened held row")):
            self.assertEqual(self.rebind(artifacts)["A"]["mapped_artifacts"],artifacts["A"])
        self.assertIn(self.path,self.window.transaction_assets.owned)
        self.assertEqual(self.window.stats["held_parent_artifact_hits"],1)
        self.window.transaction_assets.verify()

    def test_native_borrowed_original_map_and_writer(self):
        artifacts=self.capture(borrow=True)
        with patch.object(lineage,"stream_ref",side_effect=AssertionError("reopened borrowed row")):
            self.rebind(artifacts)
        self.assertIn(self.path,self.window.transaction_assets.borrowed)
        self.window.transaction_assets.verify()

    def test_cloned_or_already_consumed_capture_uses_original_reader(self):
        artifacts=self.capture()
        with patch.object(lineage,"stream_ref",wraps=lineage.stream_ref) as stream:
            self.rebind(dict(artifacts))
            self.rebind(artifacts)
            self.assertEqual(stream.call_count,2)
        self.assertEqual(self.window.stats["held_parent_artifact_hits"],0)

    def test_signed_history_source_name_and_scope_cannot_be_substituted(self):
        artifacts=self.capture()
        different=dict(artifacts["A"][0],sha256="0"*64)
        with self.assertRaisesRegex(ValueError,"REQUIRED_EXTERNAL_ARTIFACT_CHANGED"):
            self.rebind(artifacts,binding=different)
        alias=self.path.with_name("alias.olean")
        os.link(self.path,alias)
        with self.assertRaises((OSError,ValueError)):
            self.rebind(artifacts,path=alias)

    def test_unflushed_writable_section_through_alias_refuses_capture(self):
        alias=self.path.with_name("link.olean")
        os.link(self.path,alias)
        with alias.open("r+b") as stream:
            view=mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_WRITE)
        self.addCleanup(view.close)
        view[0]=view[0]^1
        with self.assertRaises((OSError,ValueError)):
            self.capture()
        self.assertEqual(self.window.stats["held_parent_artifact_hits"],0)

    def test_changed_live_owner_and_lost_journal_refuse(self):
        artifacts=self.capture()
        with patch.object(resources._ACTIVE_LOCAL,"current",None):
            with self.assertRaisesRegex(ValueError,"OWNER_CHANGED"):
                self.rebind(artifacts)
        with self.assertRaisesRegex(ValueError,"PREVIOUS_FAILURE"):
            self.window.transaction_assets.verify()

    def test_mutated_capture_digest_or_guard_fails_closed(self):
        artifacts=self.capture()
        artifacts["A"][0]["sha256"]="1"*64
        with self.assertRaisesRegex(ValueError,"CAPTURE_CHANGED"):
            self.rebind(artifacts)
        with self.assertRaisesRegex(ValueError,"PREVIOUS_FAILURE"):
            self.window.transaction_assets.verify()

    def test_final_journal_gap_after_leaf_check_refuses(self):
        artifacts=self.capture()
        owner=self.window.transaction_assets
        real=owner.parent_artifact
        def lose_interval(*args):
            result=real(*args)
            self.stack.enter_context(patch.object(owner.journal,"prove",return_value=False))
            return result
        with patch.object(owner,"parent_artifact",side_effect=lose_interval):
            with self.assertRaisesRegex(ValueError,"JOURNAL_GAP"):
                self.rebind(artifacts)
        with self.assertRaisesRegex(ValueError,"PREVIOUS_FAILURE"):
            owner.verify()


if __name__ == "__main__":
    unittest.main()
