"""R127 observation/dispatch refusals. All evidence in these unit tests is isolated."""
import contextlib
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import native_job_submission_r127 as adapter

TASK = adapter.DEFAULT
FOLDER = adapter.folder(TASK).relative_to(adapter.ROOT).as_posix() + "/"
GRANT = dict(task=TASK, run="r", worker="w", folder=FOLDER, lease="lease", attempt="ATTEMPT-r",
             generation=0, slot="s", outbox="o")
HOST, OWNER, SUPERVISOR, WORKER = [dict(pid=i, creation=100+i) for i in range(1, 5)]


def wait_for(process):
    return dict(original_wait=0, win32_exit=0, wait_object=0, native=process)


def fixture():
    first = dict(schema=adapter.SCHEMA, task=TASK, host=HOST,
                 **{k: GRANT[k] for k in ("run", "worker", "slot", "outbox")})
    worker_wait = wait_for(WORKER)
    raw = {
        "intent.json": dict(grant=GRANT, inputs=dict(seal=adapter.SEAL, ids=adapter.BUILDS, original_map=adapter.MAP)),
        "dispatch.json": dict(outer=OWNER, supervisor=SUPERVISOR),
        "outer-wait.json": wait_for(SUPERVISOR),
        "worker-start.json": dict(worker=WORKER, owner=SUPERVISOR),
        "original-wait.json": worker_wait,
        "job-receipt.json": dict(raw_exit=worker_wait, stop_reason=None, descendants_empty=True,
                                 members_before_release=[SUPERVISOR["pid"]], minimum_physical=3<<30,
                                 minimum_commit_headroom=4<<30),
        "pair_large07.json": dict(schema="BOUNDED_SHARED_PAID_ARCHIVED_MAP_OBSERVATION_V1", mode="ARCHIVED_ONLY",
                                  originals=[{"id":bid} for bid in adapter.BUILDS], rc=0,
                                  phases=[dict(phase=p, bid=adapter.BUILDS[0], canonical=adapter.MAP)
                                    for p in ("prepare", "finish", "formal_consumer")]),
        "stack-samples.json": dict(ticks=1, stacks=[], threads=[], misses={}, observer_thread_cpu_s=0.0),
    }
    records = {
        "host-start.json": first,
        "host-owner.json": dict(schema=adapter.SCHEMA, host=HOST, owner=OWNER),
        "host-wait.json": dict(schema=adapter.SCHEMA, host=HOST, owner=OWNER,
                               native_bootstrap_exit=0, result_present=True),
        "result.json": dict(schema="R126_LOCAL_NATIVE_RESULT_V1", source=adapter.SEAL,
                            grant=GRANT, supervisor_exit=0, perf_accepted=False),
    }
    return dict(aliases=[], state="RUNNING", grant=GRANT, current=True), records, raw


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.context, self.records, self.raw = deepcopy(fixture())

    def classify(self, alter=None):
        data = {k: json.dumps(v).encode() for k, v in self.raw.items()}
        if self.records.get("result.json"):
            self.records["result.json"]["raw_artifacts"] = {
                k: dict(path=FOLDER+"native/"+k, bytes=len(v), sha256=hashlib.sha256(v).hexdigest())
                for k, v in data.items()}
        if alter:
            alter(data)
        return adapter.decide(TASK, self.context, True, self.records, data.__getitem__, lambda _: True)

    def test_full_native_chain_still_requires_main_review(self):
        self.assertEqual(self.classify(), "MATCHED_WAIT_CHAIN_PENDING_INDEPENDENT_MAIN_REVIEW")

    def test_clean_absence_and_orphan_even_with_no_top_sidecar(self):
        self.context["state"] = None
        for present, expected in [(False, "NOT_SUBMITTED_NO_NATIVE_JOB"), (True, "ORPHAN_OUTPUT_NEEDS_MAIN_REVIEW")]:
            self.assertEqual(adapter.decide(TASK, self.context, present, {}, None, None), expected)

    def test_suffix_alias_from_another_date(self):
        self.context["aliases"] = [TASK.replace("20261122", "20261123")]
        self.assertEqual(self.classify(), "OUTPUT_SUFFIX_USED_BY_ANOTHER_TASK")

    def test_terminal_cannot_be_reinterpreted_as_new_task(self):
        self.context["state"] = "BLOCKED"
        self.assertEqual(adapter.decide(TASK,self.context,False,{},None,None), "EXISTING_MAIN_TASK_NEEDS_RECONCILIATION")

    def test_missing_outer_wait_and_observer_error(self):
        del self.records["host-wait.json"]
        self.assertEqual(self.classify(), "WAITING_FOR_ORIGINAL_HOST_WAIT")
        self.records["host-error.json"] = {}
        self.assertEqual(self.classify(), "NATIVE_FAIL_CLOSED_NEEDS_MAIN_REVIEW")

    def test_refuses_empty_summary_and_replaced_stack_file(self):
        with self.assertRaisesRegex(ValueError, "RAW_REFERENCE_MISMATCH"):
            self.classify(lambda data: data.update({"stack-samples.json":b"{}"}))
        self.records["result.json"] = {}
        with self.assertRaises((KeyError, ValueError)):
            self.classify()

    def test_independently_resealed_mismatches(self):
        examples = [
            ("host-owner.json","owner",dict(pid=2, creation=81)),
            ("host-start.json","outbox","stale"),
            ("result.json","grant",dict(GRANT, attempt="different")),
            ("outer-wait.json","wait_object",1),
            ("original-wait.json","win32_exit",False),
            ("worker-start.json","owner",WORKER),
            ("job-receipt.json","members_before_release",[3,4]),
            ("job-receipt.json","minimum_commit_headroom",(4<<30)-1),
            ("job-receipt.json","stop_reason","resource"),
            ("pair_large07.json","phases",[]),
            ("pair_large07.json","originals",[{"id":"wrong"}]),
            ("stack-samples.json","ticks",0),
        ]
        for file, field, value in examples:
            with self.subTest(file=file,field=field):
                self.setUp()
                group = self.records if file in self.records else self.raw
                group[file][field] = value
                with self.assertRaises((KeyError, ValueError)):
                    self.classify()

    def test_query_pid_only_after_current_grant(self):
        del self.records["host-wait.json"], self.records["result.json"]
        self.assertEqual(self.classify(), "HOST_OBSERVED_PENDING_RESOURCE_AND_JOB_CHECK")
        self.context["current"] = False
        self.assertEqual(self.classify(),"NATIVE_HOST_LIVENESS_OR_GRANT_UNVERIFIED")

    def test_database_attempt_and_outbox(self):
        db=sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory=sqlite3.Row
        db.executescript("""
            CREATE TABLE tasks(task_id,state,owner_run_id,owner_role,expected_artifact);
            CREATE TABLE worker_leases(task_id,run_id,worker_id,lease_id,attempt_id,fencing_generation,state,expires_at,invalidated_at);
            CREATE TABLE spawn_outbox(task_id,attempt_id,host_actor_id,state,outbox_id,slot_id);
            CREATE TABLE agent_slots(task_id,slot_id,holder,state);
            CREATE TABLE leases(task_id,run_id,path,exclusive);
            CREATE TABLE task_fencing(task_id,current_attempt_id,fencing_generation);""")
        db.execute("INSERT INTO tasks VALUES (?,?,?,?,?)",(TASK,"RUNNING","r","CHILD_WORKER",FOLDER+"result.json"))
        db.execute("INSERT INTO worker_leases VALUES (?,'r','w','lease','ATTEMPT-r',0,'ACTIVE','2999-01-01T00:00:00+00:00',NULL)",(TASK,))
        db.execute("INSERT INTO spawn_outbox VALUES (?,'ATTEMPT-r','w','ACKED','o','s')",(TASK,))
        db.execute("INSERT INTO agent_slots VALUES (?,'s','w','HELD')",(TASK,))
        db.execute("INSERT INTO leases VALUES (?,'r',?,1)",(TASK,"work/resume/"+TASK+".md"))
        state = lambda: adapter.main_state(db,TASK,adapter.folder(TASK))
        self.assertTrue(state()["current"])
        self.assertEqual(state()["grant"],GRANT)
        db.execute("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00+00:00'")
        self.assertFalse(state()["current"])
        db.execute("INSERT INTO task_fencing VALUES (?,'another-attempt',1)",(TASK,))
        self.assertIsNone(state()["grant"])

    def test_submit_refuses_without_a_connected_backend(self):
        with patch.object(adapter,"observe",return_value={"submit_authorized":False}), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(adapter.main(["submit"]),78)
        self.assertEqual(json.loads(output.getvalue())["refusal"],adapter.NO_TRANSPORT)


if __name__ == "__main__":
    unittest.main()
