"""A stale signed digest cannot authorize bytes before a current-file guard is acquired."""
import hashlib
import json
import os
from pathlib import Path
import unittest

import scoped_leaf_producer_r12 as producer
import scoped_paid_windows_change_bindings_r12 as paid

ROOT=Path(os.environ.get("R123_REPAIR_TEST_ROOT",Path(__file__).resolve().parents[2])).resolve()
EVIDENCE=ROOT/"work/session/R12-20261119/r123-fresh-close-restart"
GOOD="cf0f070b386b90137799c216a9315bcc1156d359086f054f9f7c2cf2dab08c3d"
CURRENT="8b53aec1335591a14a18595128ed533482aa4b85cbfe90e14ad6d8e917eba5e2"


@unittest.skipUnless(os.name=="nt","real NTFS share guards required")
class UnheldDigestRepair(unittest.TestCase):
    def test_original_changed_bytes_are_hashed_by_direct_and_pinned_readers(self):
        oracle=json.loads((EVIDENCE/"guarded-corroboration-original.json").read_bytes())
        archived=(EVIDENCE/"frozen_failure/closed-mapping-observed-bytes.bin").read_bytes()
        subject=ROOT/oracle["name"]
        self.assertEqual(oracle["seed_token"]["sha256"],GOOD)
        self.assertEqual(hashlib.sha256(archived).hexdigest(),CURRENT)
        self.assertEqual(len(archived),8528)
        for backend in (paid,producer._paid_change_reader()):
            with self.subTest(backend=backend.Reader):
                reader=backend.Reader(ROOT,{oracle["name"]:oracle["seed_token"]})
                with reader.api.guarded(subject) as (_,stream):
                    self.assertEqual(stream.read(),archived)
                    reference=reader.read(subject)
                self.assertEqual(reference,dict(path=oracle["name"],bytes=len(archived),sha256=CURRENT))
                self.assertEqual((reader.open_count,reader.hits,reader.hashed_bytes),(1,0,len(archived)))
