"""Failure-only, no Lake, no settlement. All negative changes are local to fixtures."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import ordinary_incomplete_resource_recovery as recovery


def ref(path, raw):
    return {"path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class InputVectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        runner = recovery.RUNNER_PATH
        old_code, new_code = b"signed old runner", b"signed new runner"
        self.old = ref(runner, old_code)
        self.new = ref(runner, new_code)
        self.persist("archive/" + runner, old_code)
        self.persist(runner, new_code)
        receipt = {"time": "2026-11-19T05:00:00Z", "historical_sources": "archive",
                   "files": {runner: {"before": self.old["sha256"], "after": self.new["sha256"]}}}
        raw = json.dumps(receipt).encode()
        self.persist("receipt.json", raw)
        mock = patch.object(recovery, "RUNNER_INSTALL", ref("receipt.json", raw))
        mock.start()
        self.addCleanup(mock.stop)
        self.target = "FinitePGroups.FrontierR4.VectorFixture"
        self.source = "FinitePGroups/FrontierR4/VectorFixture.lean"
        prefix = ("tools/coordinator/builds.py", "tools/coordinator/build_resources.py",
                  "config/coordinator.toml", "tools/coordinator/theorem_tree_leaf.py",
                  "tools/coordinator/fresh_full_tree.py", "tools/coordinator/fresh_artifact.py",
                  "lean-toolchain", "lake-manifest.json", "lakefile.toml")
        self.common = [self.persist(p, p.encode()) for p in prefix]
        tail = ("tools/coordinator/interrupted_generation_recovery.py", self.source)
        self.end = [self.persist(p, p.encode()) for p in tail]
        self.extra = [self.persist(p, p.encode()) for p in
                      ("tools/coordinator/full_build_guard_r12.py", "tools/coordinator/basis_inventory.py")]

    def persist(self, path, raw):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
        return ref(path, raw)

    def inputs(self, new):
        return [(self.new if new else self.old).copy(), *self.common,
                *(self.extra if new else []), *self.end]

    def check(self, inputs, *, new=True, metadata=None, dates=None):
        hour = "06" if new else "04"
        row = {"validated_target": self.target, "created_at": f"2026-11-19T{hour}:01:00Z",
               "started_at": f"2026-11-19T{hour}:02:00Z", **(dates or {})}
        meta = {"child_start_observed_before_utc": f"2026-11-19T{hour}:02:00.200Z",
                "finished_at_utc": f"2026-11-19T{hour}:03:00Z", **(metadata or {})}
        return recovery.validate_runner_inputs(self.root, row, inputs, meta)

    def test_each_signed_source_selects_one_vector(self):
        self.check(self.inputs(True))
        self.check(self.inputs(False), new=False)

    def test_cannot_downgrade_or_upgrade_by_choosing_input_length(self):
        for new in (True, False):
            items = self.inputs(not new)
            items[0] = (self.new if new else self.old).copy()
            with self.subTest(new=new), self.assertRaisesRegex(ValueError, "EXACT_RUNNER_INPUTS"):
                self.check(items, new=new)

    def test_foreign_runner_hash_and_byte_count(self):
        for edit, reason in (({"sha256": "f" * 64}, "UNKNOWN_RUNNER_REVISION"),
                             ({"bytes": self.new["bytes"] + 1}, "RUNNER_SOURCE_BINDING"),
                             ({"bytes": True}, "EXACT_RUNNER_INPUTS")):
            items = self.inputs(True)
            items[0].update(edit)
            with self.subTest(edit=edit), self.assertRaisesRegex(ValueError, reason):
                self.check(items)

    def test_foreign_archive_or_current_runner_bytes(self):
        for new, path in ((False, "archive/" + recovery.RUNNER_PATH), (True, recovery.RUNNER_PATH)):
            self.persist(path, b"identical vocabulary, unapproved runner")
            with self.subTest(new=new), self.assertRaisesRegex(ValueError, "RUNNER_SOURCE_BINDING"):
                self.check(self.inputs(new), new=new)

    def test_install_receipt_byte_change(self):
        self.persist("receipt.json", b"{}")
        with self.assertRaisesRegex(ValueError, "REFERENCE_CHANGED"):
            self.check(self.inputs(True))

    def test_cross_generation_and_crossing_the_boundary(self):
        with self.assertRaisesRegex(ValueError, "RUNNER_REVISION_WINDOW"):
            self.check(self.inputs(False), new=True)
        with self.assertRaisesRegex(ValueError, "RUNNER_REVISION_WINDOW"):
            self.check(self.inputs(True), new=False)
        with self.assertRaisesRegex(ValueError, "RUNNER_REVISION_WINDOW"):
            self.check(self.inputs(False), new=False,
                       metadata={"finished_at_utc": "2026-11-19T05:00:00Z"})

    def test_time_order_and_zone(self):
        with self.assertRaisesRegex(ValueError, "RUNNER_TIME_ORDER"):
            self.check(self.inputs(True), dates={"created_at": "2026-11-19T09:00:00Z"})
        with self.assertRaisesRegex(ValueError, "RUNNER_TIME_ZONE"):
            self.check(self.inputs(True), dates={"started_at": "2026-11-19T06:02:00"})

    def test_missing_repeated_swapped_and_unexpected_slot(self):
        original = self.inputs(True)
        variants = (original[:10] + original[11:], original[:10] + [original[10]] + original[10:],
                    original[:10] + [original[11], original[10]] + original[12:],
                    original[:-2] + [original[-1], original[-2]],
                    [original[1], original[0]] + original[2:],
                    original[:-1] + [ref("FinitePGroups/FrontierR4/Other.lean", b"x")])
        for i, items in enumerate(variants):
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "EXACT_RUNNER_INPUTS"):
                self.check(items)

    def test_guard_and_inventory_require_exact_bytes(self):
        for i in (10, 11):
            items = self.inputs(True)
            items[i] = dict(items[i], sha256="f" * 64)
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "REFERENCE_CHANGED"):
                self.check(items)
                for b in items:  # Same complete current-input check required by settlement.
                    recovery.read_bound(self.root, b)


class OriginalPayloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path.cwd().resolve()
        if not (cls.root / recovery.RUNNER_INSTALL["path"]).is_file():
            raise unittest.SkipTest("original protected deployment evidence unavailable")

    def read_capture(self, bid):
        from worker_protocol import default_db_path
        with closing(sqlite3.connect(Path(default_db_path(self.root)).resolve().as_uri() + "?mode=ro",
                                     uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            row = dict(conn.execute("select * from builds where build_id=?", (bid,)).fetchone())
            settled = [json.loads(x["payload"]) for x in conn.execute(
                "select payload from events where build_id=? and event_type='PROGRESS'", (bid,))
                if json.loads(x["payload"]).get("kind") == recovery.RESULT_KIND]
        self.assertLessEqual(len(settled), 1)
        if settled:
            row.update(state="RUNNING", tokens=1, finished_at="", exit_code=None)
            self.assertEqual(recovery.api._ordinary_lean_digest(row), settled[0]["original_row_sha256"])
            bindings = settled[0]["original_evidence_refs"]
        else:
            self.assertEqual(row["state"], "RUNNING")
            bindings = [recovery.api._ordinary_lean_read(self.root,
                self.root / ".coord/build_exit" / (bid + s), 2 << 20)[1] for s in recovery.SUFFIXES]
        data, refs, raw = recovery.load_originals(self.root, bid, bindings)
        return row, data, refs, raw

    def test_exact_historical_payload_and_original_row(self):
        for bid, length in (("B-20261118T223353Z-69c94b70", 12), ("B-20261119T072717Z-bb786382", 14)):
            with self.subTest(bid=bid):
                capture = self.read_capture(bid)
                result = recovery.validate_original_payload(self.root, *capture)
                self.assertEqual(len(result["inputs"]), length)
                self.assertEqual(result["actual_child_exit_code"], 3758096385)
                self.assertIs(capture[1][".resources.json"]["owned_descendants_quiescent"], False)

    def test_original_child_wait_and_resource_failure_remain_mandatory(self):
        bid = "B-20261119T072717Z-bb786382"
        for key, field, value, reason in ((".ordinary.wait.json", "actual_child_exit_code", 0, "ORIGINAL_NONZERO_WAIT"),
                                          (".resources.json", "reason", "JOB_MEMORY", "ORIGINAL_INCOMPLETE_RESOURCE"),
                                          (".metadata.json", "runtime_qualified", True, "EXACT_INCOMPLETE_FAILURE")):
            with self.subTest(field=field):
                row, data, refs, raw = self.read_capture(bid)
                data[key][field] = value
                with self.assertRaisesRegex(ValueError, reason):
                    recovery.validate_original_payload(self.root, row, data, refs, raw)



class ScopedNativeInstallTests(unittest.TestCase):
    def setUp(self):
        self.fixture=InputVectorTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f=self.fixture
        newer=b"latest signed ordinary supervisor with scoped native branch"
        self.third=ref(recovery.RUNNER_PATH,newer)
        self.mock=patch.object(recovery,"DIRECT_RUNNER_SHA256",self.third["sha256"])
        self.mock.start()
        self.addCleanup(self.mock.stop)
        previous=(f.root/recovery.RUNNER_PATH).read_bytes()
        before=f.persist(recovery.DIRECT_OLD_SOURCE,previous)
        after=f.persist(recovery.DIRECT_DRAFT_SOURCE,newer)
        f.persist(recovery.RUNNER_PATH,newer)
        self.inst={"schema":"SCOPED_NATIVE_LEAF_RUNNER_TRANSITION_V1","path":recovery.RUNNER_PATH,
                   "installed_at":"2026-11-19T07:00:00.123456Z","before":before,"after":after,
                   "task_id":"TASK-INSTALL","run_id":"RUN-INSTALL"}
        self.raw=json.dumps(self.inst).encode()
        self.binding=f.persist(recovery.DIRECT_TRANSITION_PATH,self.raw)
        db=f.root/".coord/state.sqlite";db.parent.mkdir()
        self.db=sqlite3.connect(db);self.addCleanup(self.db.close)
        self.db.execute("create table events(event_type,agent,ts,task_id,run_id,payload)")

    def event(self, *, agent="main"):
        self.db.execute("insert into events values(?,?,?,?,?,?)",("PROGRESS",agent,"2026-11-19T07:00:01Z",
                        "TASK-INSTALL","RUN-INSTALL",json.dumps({"kind":recovery.DIRECT_TRANSITION_KIND,
                                                               "installation":self.binding})))
        self.db.commit()

    def latest(self):
        f=self.fixture;vec=f.inputs(True);vec[0]=self.third
        f.check(vec,dates={"created_at":"2026-11-19T07:01:00Z","started_at":"2026-11-19T07:02:00Z"},
                metadata={"child_start_observed_before_utc":"2026-11-19T07:02:00.2Z",
                          "finished_at_utc":"2026-11-19T07:03:00Z"})

    def test_three_exact_sources_and_old_window(self):
        self.event()
        self.fixture.check(self.fixture.inputs(False),new=False)
        self.fixture.check(self.fixture.inputs(True))
        self.latest()
        f=self.fixture
        with self.assertRaisesRegex(ValueError,"RUNNER_REVISION_WINDOW"):
            f.check(f.inputs(True),metadata={"finished_at_utc":"2026-11-19T07:00:00.123456Z"})
        f.persist(recovery.DIRECT_OLD_SOURCE,b"changed")
        with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):f.check(f.inputs(True))

    def test_request_without_main_or_second_marker_never_selects_new_runner(self):
        self.event(agent="worker")
        with self.assertRaisesRegex(ValueError,"UNKNOWN_RUNNER_REVISION"):self.latest()
        self.event();self.latest();self.event()
        with self.assertRaisesRegex(ValueError,"AMBIGUOUS_RUNNER_INSTALL"):self.latest()

    def test_mixed_vector_foreign_source_and_changed_receipt_refuse(self):
        self.event()
        f=self.fixture
        bad=f.inputs(True);bad[0]=self.third
        with self.assertRaisesRegex(ValueError,"RUNNER_REVISION_WINDOW"):f.check(bad)
        with self.assertRaisesRegex(ValueError,"EXACT_RUNNER_INPUTS"):
            f.check(bad[:-2]+list(reversed(bad[-2:])),dates={"created_at":"2026-11-19T07:01:00Z",
                    "started_at":"2026-11-19T07:02:00Z"},metadata={"child_start_observed_before_utc":
                    "2026-11-19T07:02:00.2Z","finished_at_utc":"2026-11-19T07:03:00Z"})
        f.persist(recovery.DIRECT_TRANSITION_PATH,b"{}")
        with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):self.latest()

    def test_direct_evidence_is_never_a_lake_head(self):
        row={"state":"RUNNING","exit_code":None,"class":"B2","resource_class":"B2",
             "build_kind":"LEAN_FRESH_ARTIFACT","plane":"BUILD"}
        with self.assertRaisesRegex(ValueError,"LIVE_MAIN_B2_ROW"):
            recovery.validate_original_payload(self.fixture.root,row,{},{},{})


if __name__ == "__main__":
    unittest.main()
