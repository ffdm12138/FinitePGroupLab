"""The ordinary schema upgrade indexes complete original event rows by build."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

import store


class IndexedPaidEventLookup(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "state.sqlite"
        self.conn = store.connect(self.path)
        self.addCleanup(self.conn.close)

    def append(self, bid, event_type, payload, task="T", run="R"):
        return self.conn.execute(
            "INSERT INTO events(ts,event_type,task_id,run_id,build_id,agent,payload) VALUES(?,?,?,?,?,?,?)",
            ("2026-11-21T00:00:00Z",event_type,task,run,bid,"main",payload)).lastrowid

    def test_new_and_existing_databases_keep_complete_rows_and_late_duplicates(self):
        index = "idx_events_build"
        names = lambda: [r["name"] for r in self.conn.execute("PRAGMA index_list(events)")]
        self.assertIn(index,names())
        self.conn.execute("DROP INDEX idx_events_build")
        self.append("B","BUILD_GRANTED",'{"grant":1}')
        self.append("other","BUILD_PASS",'{"for":"foreign"}')
        self.append("B","PROGRESS",'{"state":"running"}')
        original = self.append("B","BUILD_PASS",'{"exit":0}')
        self.append("B","BUILD_PASS",'{"similar":true}',task="other")
        sqls = [
            ("SELECT * FROM events WHERE build_id=? AND event_type LIKE 'BUILD_%' ORDER BY event_id",("B",)),
            ("SELECT * FROM events WHERE build_id=? AND event_type=?",("B","BUILD_PASS")),
            ("SELECT * FROM events WHERE build_id=? AND event_type=?",("B","PROGRESS")),
            ("SELECT * FROM events WHERE task_id=? AND run_id=? AND build_id=? AND event_type=?",
             ("T","R","B","BUILD_GRANTED")),
            ("SELECT * FROM events WHERE build_id=? AND event_type=?",("missing","BUILD_PASS")),
        ]
        def complete():
            return [[tuple(row) for row in self.conn.execute(sql,args)] for sql,args in sqls]
        before = complete()
        old_version = self.conn.execute("PRAGMA schema_version").fetchone()[0]
        # Reopening the ordinary connection is the upgrade path for an existing database.
        with closing(store.connect(self.path)) as migrated:
            self.assertGreater(migrated.execute("PRAGMA schema_version").fetchone()[0],old_version)
        self.assertEqual(before,complete())
        self.assertEqual(names().count(index),1)
        self.assertEqual([r["name"] for r in self.conn.execute("PRAGMA index_info(idx_events_build)")],["build_id"])
        current_version = self.conn.execute("PRAGMA schema_version").fetchone()[0]
        store.ensure_os_schema(self.conn)
        self.assertEqual(self.conn.execute("PRAGMA schema_version").fetchone()[0],current_version)
        for sql,args in sqls:
            plan = " ".join(row["detail"] for row in self.conn.execute("EXPLAIN QUERY PLAN "+sql,args))
            self.assertIn("SEARCH events USING INDEX idx_events_build",plan)
            self.assertNotIn("TEMP B-TREE",plan)
        later = self.append("B","BUILD_PASS",'{"exit":0}')
        passes = complete()[1]
        self.assertEqual([r[0] for r in passes],[original,before[1][1][0],later])
        self.assertEqual(passes[0][1:],passes[-1][1:])
        self.assertEqual(complete()[2:],before[2:])


if __name__ == "__main__":
    unittest.main()
