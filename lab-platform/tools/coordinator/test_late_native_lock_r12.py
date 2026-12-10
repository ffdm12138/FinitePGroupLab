import os
from pathlib import Path
import tempfile
import sqlite3
from contextlib import closing
import unittest

import lean_resource_lock as locks


@unittest.skipUnless(os.name == "nt", "Windows file-identity tests")
class ExactHandleRetirement(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(prefix="r12-native-adoption-")
        self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name).resolve()
        self.bid='B-20261119T185312Z-9360da59'
        self.active=self.root/'tools/coordinator/.lean_resource.lock'
        self.retired=locks._retired_path(self.root,self.bid)
        self.retired.parent.mkdir(parents=True)
        self.db=self.root/'.coord/state.sqlite'
        with closing(sqlite3.connect(self.db,isolation_level=None)) as conn:
            conn.executescript("CREATE TABLE builds(build_id,state,tokens,build_kind); CREATE TABLE events(build_id,event_type,agent,payload);")
        self.receipt=locks.acquire(self.active,"BUILD:"+self.bid+":B2")

    def retire(self):
        return locks.retire_build_for_main_adoption(self.root,self.bid,self.receipt)

    def test_move_same_inode_and_retry(self):
        self.assertEqual(self.retire(),self.retired)
        self.assertFalse(self.active.exists());self.assertEqual(self.retired.stat().st_ino,self.receipt['identity']['ino'])
        self.assertEqual(self.retire(),self.retired)

    def test_foreign_destination_is_never_replaced(self):
        self.retired.write_bytes(b'outside')
        with self.assertRaises(OSError):self.retire()
        self.assertTrue(self.active.exists());self.assertEqual(self.retired.read_bytes(),b'outside')

    def test_missing_both_cannot_become_retired(self):
        self.assertTrue(locks.release(self.active,self.receipt))
        with self.assertRaises(OSError):self.retire()
        self.assertFalse(self.retired.exists())

    def test_same_content_different_inode_cannot_complete(self):
        self.retire()
        self.retired.rename(self.retired.with_suffix('.original'))
        self.retired.write_bytes(self.receipt['holder'].encode())
        with self.assertRaises(OSError):self.retire()

    def test_other_acquired_holder_never_touched(self):
        self.retire();other=locks.acquire(self.active,'BUILD:other:B1')
        with self.assertRaises(OSError):self.retire()
        self.assertTrue(locks.release(self.active,other))
        self.assertEqual(locks.verify_retired_build_receipt(self.root,self.bid,self.receipt),self.retired)

    def test_original_acquired_receipt_required(self):
        self.receipt['evidence_kind']='RECOVERY_SNAPSHOT'
        with self.assertRaises(OSError):self.retire()
        self.assertTrue(self.active.exists())

    def test_competing_exclusive_handle(self):
        fd=locks._pin(self.active)
        try:
            with self.assertRaises(OSError):self.retire()
            self.assertFalse(self.retired.exists())
        finally:
            os.close(fd)
        self.assertEqual(self.retire(),self.retired)

    def test_hardlinked_or_wrong_locator(self):
        os.link(self.active,self.retired.parent/'unrelated')
        with self.assertRaises(OSError):self.retire()
        with self.assertRaises((OSError,ValueError)):
            locks.retire_build_for_main_adoption(self.root,'../other',self.receipt)
        self.assertTrue(self.active.exists())

    def test_retired_before_sql_commit_reserves_physical_slot_even_with_capacity_two(self):
        with closing(sqlite3.connect(self.db,isolation_level=None)) as conn:
            conn.execute("insert into builds values(?, 'RUNNING',1,'LEAN_FRESH_ARTIFACT')",(self.bid,))
            conn.execute("insert into events values(?,'PROGRESS','main',?)",(self.bid,'{"kind":"MAIN_PREPARED_COMPLETED_NATIVE_ADOPTION_V1"}'))
        self.retire()
        for holder in ('BUILD:next:B1','DIAGNOSTIC:bounded'):
            self.assertIsNone(locks.acquire(self.active,holder))
            self.assertFalse(self.active.exists())
        with closing(sqlite3.connect(self.db,isolation_level=None)) as conn:conn.execute("update builds set state='DONE',tokens=0")
        other=locks.acquire(self.active,'BUILD:next:B1')
        self.assertIsNotNone(other);self.assertTrue(locks.release(self.active,other))

    def test_abandoned_transition_rechecks_original_preparation(self):
        import subprocess,sys,time
        with closing(sqlite3.connect(self.db,isolation_level=None)) as conn:
            conn.execute("insert into builds values(?, 'RUNNING',1,'LEAN_FRESH_ARTIFACT')",(self.bid,))
            conn.execute("insert into events values(?,'PROGRESS','main',?)",(self.bid,'{"kind":"MAIN_PREPARED_COMPLETED_NATIVE_ADOPTION_V1"}'))
        marker=self.root/'mutex-owned'
        program="""import os,sys,time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import lean_resource_lock as lock
with lock._native_slot_transition(Path(sys.argv[2])):
    Path(sys.argv[3]).touch()
    time.sleep(0.4)
    os._exit(23)
"""
        self.retire()
        child=subprocess.Popen([sys.executable,'-I','-B','-c',program,str(Path(locks.__file__).parent),
                                str(self.active),str(marker)],creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            for _ in range(200):
                if marker.exists():break
                time.sleep(0.025)
            self.assertTrue(marker.exists())
            self.assertIsNone(locks.acquire(self.active,'VERIFY:after-abandon'))
            self.assertEqual(child.wait(timeout=5),23)
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=3)
        self.assertFalse(self.active.exists())
