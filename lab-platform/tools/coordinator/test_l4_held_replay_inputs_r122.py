"""Real NTFS data and namespace protection exercised through the normal replay reader."""
from contextlib import contextmanager
import hashlib
import mmap
import os
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

import performance_resource_scheduling_r122 as scheduling
import scoped_leaf_producer_r12 as producer
import scoped_l4_read_snapshot_r122 as snapshot
import theorem_tree_lineage as lineage
import test_bounded_paid_input_batch_r122 as fixtures


@unittest.skipUnless(os.name == "nt", "requires Windows NTFS file identity and USN")
class ReplayInputTests(unittest.TestCase):
    binding = hashlib.sha256(b"transaction one").hexdigest()

    def setUp(self):
        self.example = fixtures.SharedInputs()
        self.example.setUp()
        self.addCleanup(self.example.doCleanups)
        self.root = self.example.root
        (self.root / "lean-toolchain").write_bytes(b"leanprover/lean4:fixture")
        self.artifact = self.example.a

    @contextmanager
    def active(self, binding=None):
        check = lambda: None
        key = (self.root, "L4", "tx1")
        with patch.object(scheduling._ACTIVE_LOCAL, "current", (key,check), create=True):
            with producer.paid_l4_scope(self.root, "tx1", check) as paid:
                with snapshot.transaction_evaluation(self.root, binding or self.binding, check_budget=check) as w:
                    yield w,paid

    def read(self):
        return lineage.stream_ref(self.root, self.artifact)

    def test_genuine_first_hash_then_held_early_small_read(self):
        previous = self.read()
        with self.active() as (w,paid):
            self.assertEqual(self.read(),previous)
            self.assertEqual(self.read(),previous)
            self.assertEqual((w.stats["replay_first_reads"],w.stats["replay_first_read_hits"],paid.issued),(1,1,0))
            with self.assertRaises(OSError):
                self.artifact.write_bytes(b"replaced")
            with self.assertRaises(OSError):
                self.artifact.rename(self.artifact.with_suffix(".moved"))
            w.verify_for_commit(self.binding)
        self.artifact.write_bytes(b"after release")
        self.assertNotEqual(self.read(),previous)

    def test_existing_hardlink_writer_and_mapped_writer(self):
        alias = self.artifact.with_name("alias.olean")
        os.link(self.artifact,alias)
        with self.active() as (w,_):
            self.read()
            with self.assertRaises(OSError):
                alias.write_bytes(b"alias")
            w.verify_for_commit(self.binding)
        source = alias.open("r+b")
        mapping = mmap.mmap(source.fileno(),0,access=mmap.ACCESS_WRITE)
        source.close()
        try:
            with self.active() as (w,_):
                with self.assertRaises((OSError, ValueError)):
                    self.read()
                with self.assertRaises(ValueError):
                    w.verify_for_commit(self.binding)
        finally:
            mapping.close()

    def test_owner_lost_thread_and_cursor_refused(self):
        with self.active() as (w,_):
            self.read()
            owned = w.transaction_assets
            outcome = []
            def foreign():
                try:
                    owned.check(final=True)
                except ValueError as exc:
                    outcome.append(str(exc))
            thread = threading.Thread(target=foreign)
            thread.start()
            thread.join()
            self.assertTrue(outcome and "OWNER_CHANGED" in outcome[0])
            with self.assertRaisesRegex(ValueError,"PREVIOUS_FAILURE"):
                w.verify_for_commit(self.binding)

    def test_journal_gap_latches_and_initial_unavailable_reads_full(self):
        with self.active() as (w,_):
            self.read()
            with patch.object(w.transaction_assets.journal,"prove",return_value=False):
                with self.assertRaisesRegex(ValueError,"JOURNAL_GAP"):
                    w.verify_for_commit(self.binding)

            with self.assertRaisesRegex(ValueError,"PREVIOUS_FAILURE"):
                w.verify_for_commit(self.binding)
        with self.active() as (w,_), patch.object(w.transaction_assets,"_init_journal",side_effect=OSError("unsupported")):
            old = self.read()
            self.artifact.write_bytes(b"fresh")
            self.assertNotEqual(self.read(),old)
            self.assertEqual(w.stats["replay_journal_unavailable"],1)
            w.verify_for_commit(self.binding)

    def test_two_original_receipts_exact_ref_and_separate_bound(self):
        parent = self.root / "work/r7fr/0123456789abcdef"
        parent.mkdir(parents=True)
        def receipt(w,path):
            ref = {"path":path.relative_to(self.root).as_posix(), "bytes":5,
                   "sha256":hashlib.sha256(b"hello").hexdigest()}
            return w.recovery_receipt_digest(path,path.stat(),ref)
        paths = [parent/name for name in ("result.json","p2.result.json","p1.result.json")]
        other = parent.with_name("0123456789abcdee") / "result.json"
        other.parent.mkdir()
        for path in (*paths,other):
            path.write_bytes(b"hello")
        with self.active() as (w,_), patch.object(snapshot,"_MAX_TRANSACTION_FILES",0):
            for path in paths[:2]:
                self.assertEqual(receipt(w,path),hashlib.sha256(b"hello").hexdigest())
                self.assertEqual(receipt(w,path),hashlib.sha256(b"hello").hexdigest())
            self.assertIsNone(receipt(w,paths[2]))
            self.assertIsNone(receipt(w,other))
            self.assertEqual((w.stats["recovery_receipt_first_reads"],w.stats["recovery_receipt_hits"]),(2,2))
            with self.assertRaises(OSError):
                paths[0].write_bytes(b"other")
            w.verify_for_commit(self.binding)
        paths[0].write_bytes(b"false")
        with self.active() as (w,_):
            with self.assertRaisesRegex(ValueError,"CONTENT_CHANGED"):
                receipt(w,paths[0])
            with self.assertRaisesRegex(ValueError,"PREVIOUS_FAILURE"):
                w.verify_for_commit(self.binding)

    def test_writer_requires_file_id_still_enrolled_and_releases_on_error(self):
        with self.active() as (w,_):
            self.read()
            tx = w.transaction_assets
            handle = tx.owned[self.artifact][0]
            tx.journal.file_ids.remove(tx.journal.ident(handle)[1])
            with self.assertRaisesRegex(ValueError, "FINAL_JOURNAL_ID"):
                w.verify_for_commit(self.binding)
            with self.assertRaisesRegex(ValueError, "PREVIOUS_FAILURE"):
                w.verify_for_commit(self.binding)
        self.artifact.write_bytes(b"released on refusal")

    def test_after_writer_exit_only_closes_held_file_and_journal(self):
        with self.active() as (w,_):
            self.read()
            w.verify_for_commit(self.binding)
            after = patch.object(w.api, "verify_path", side_effect=AssertionError("late verification"))
            after.start()
        after.stop()
        self.artifact.write_bytes(b"closed")

    def test_ancestor_rename_restoration(self):
        with self.active() as (w,_):
            self.read()
            directory = self.artifact.parent
            alternate = directory.with_name("Moved")
            try:
                directory.rename(alternate)
            except PermissionError:
                w.verify_for_commit(self.binding)
            else:
                alternate.rename(directory)
                with self.assertRaisesRegex(ValueError,"TRACKED_JOURNAL_CHANGE"):
                    w.verify_for_commit(self.binding)

    def test_opaque_or_absent_transaction_and_capacity(self):
        with self.active("invalid" * 9 + "x") as (w,_):
            self.assertIsNone(w.transaction_assets)
            self.assertEqual(self.read()["bytes"],self.artifact.stat().st_size)
        with self.active() as (w,_), patch.object(snapshot,"_MAX_TRANSACTION_FILES",0):
            self.read()
            self.assertEqual(w.stats["replay_capacity_fallbacks"],1)
            self.assertEqual(w.stats["replay_first_reads"],0)
            w.verify_for_commit(self.binding)

    def test_exact_already_issued_paid_guard_before_and_after_commit(self):
        ex = self.example
        signed = ex.first
        inputs = dict(ex.inputs,derived_setup={"bytes":signed["bytes"],"sha256":signed["sha256"]},schema="FIXTURE")
        expected = producer.artifact_map_digest(self.root,self.root/signed["path"],ex.pinned,
                      reference=signed,parent=inputs["parent"])
        record = dict(job={"build_id":"B-A"},source={"path":"Example.lean"},setup_snapshot=signed,
                      inputs=inputs,artifact_map=expected)
        independent = self.read()
        with self.active() as (w,paid):
            self.assertEqual(paid.consume("Example",record,ex.pinned),expected)
            self.assertEqual(self.read(),independent)
            self.assertEqual((w.stats["replay_paid_hits"],w.stats["replay_first_reads"]),(1,0))
            w.verify_for_commit(self.binding)
            paid.verify_for_commit()
            with patch.object(paid.maps,"fallback","proof lost"):
                with self.assertRaisesRegex(ValueError,"GUARD_CHANGED"):
                    w.verify_for_commit(self.binding)
        self.artifact.write_bytes(b"closed")

if __name__ == "__main__":
    unittest.main()
