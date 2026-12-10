import owned_native_records as native_records
"""R126 Windows integration checks. Only the test databases receive writes."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import build_resources
import theorem_tree_leaf as leaf

ROOT = Path(__file__).resolve().parents[2]
import scoped_leaf_producer_r126 as producer
import native_paid_map as map_owner

batch = producer._paid_batch_provider()
PRODUCER_FILE = Path(producer.__file__).resolve()
PRODUCER = {"path": PRODUCER_FILE.relative_to(ROOT).as_posix(),
            "bytes": PRODUCER_FILE.stat().st_size,
            "sha256": hashlib.sha256(PRODUCER_FILE.read_bytes()).hexdigest()}
IDS = ("B-20261121T073758Z-f1380961", "B-20261121T095730Z-2ea86a71")
SHA = hashlib.sha256(Path(batch.__file__).read_bytes()).hexdigest()


@unittest.skipUnless(os.name == "nt", "requires Windows native process and file handles")
class NoClockProvider(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="paid-map-r126-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.pinned = self.root / "pinned"
        self.a = self.root / ".lake/build/A.olean"
        self.b = self.root / ".lake/build/B.olean"
        for p in (self.a, self.b, self.pinned / "lib/lean/Init.olean", self.pinned / "bin/rt.dll"):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(p.name.encode())
        (self.root / ".coord/build_exit").mkdir(parents=True)
        (self.root / "config").mkdir()
        shutil.copyfile(ROOT / "config/coordinator.toml", self.root / "config/coordinator.toml")
        self.inputs = {"toolchain":{"pinned":"fixture"}, "parent":{"module":"Example","historical_complete_map":None}}
        now = datetime.now(timezone.utc)
        self.binding = dict(task_id="T",run_id="R",worker_id="W",lease_id="L",attempt="A",
                            generation=0,slot_id="S",outbox_id="O")
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as db:
            db.executescript("""
                CREATE TABLE worker_leases(task_id,run_id,worker_id,lease_id,attempt_id,
                    fencing_generation,state,expires_at,invalidated_at,issued_at);
                CREATE TABLE task_fencing(task_id,current_attempt_id,fencing_generation);
                CREATE TABLE tasks(task_id,state,owner_run_id);
                CREATE TABLE agent_slots(slot_id,task_id,holder,state);
                CREATE TABLE spawn_outbox(outbox_id,task_id,slot_id,host_actor_id,state,attempt_id,created_at,acked_at);
                INSERT INTO tasks VALUES('T','RUNNING','R');
                INSERT INTO agent_slots VALUES('S','T','W','HELD');
            """)
            db.execute("INSERT INTO worker_leases VALUES ('T','R','W','L','A',0,'ACTIVE',?,'',?)",
                       ((now+timedelta(minutes=15)).isoformat(),now.isoformat()))
            db.execute("INSERT INTO spawn_outbox VALUES ('O','T','S','W','ACKED','',?,?)",
                       (now.isoformat(),now.isoformat()))
            db.commit()
        self.authority = batch.LiveAuthority(self.root,self.binding,SHA,producer_source=PRODUCER)

    def sql(self, statement, params=()):
        with closing(sqlite3.connect(self.root / ".coord/state.sqlite")) as db:
            db.execute(statement,params)
            db.commit()

    def setup_ref(self, bid, entries):
        p = self.root / ".coord/build_exit" / (bid + ".module.setup.json")
        p.write_text(json.dumps({"importArts":{x.stem:[[str(x)]] for x in entries}}))
        return leaf.file_bytes(self.root,p)[1]

    def test_elapsed_time_and_same_lease_renewal(self):
        with batch.Owner(self.root, IDS, self.authority).activate() as owner:
            before = dict(owner.descriptor)
            self.sql("UPDATE worker_leases SET expires_at=?",
                     ((datetime.now(timezone.utc)+timedelta(hours=8)).isoformat(),))
            with patch.object(batch.time,"monotonic",return_value=10**10):
                self.assertEqual(owner.submit(lambda:5).result(),5)
                self.assertEqual(before, owner.descriptor)
                self.assertNotIn("expires_utc", owner.descriptor)

    def test_old_lease_cannot_be_substituted(self):
        self.sql("UPDATE worker_leases SET lease_id='NEW'")
        with self.assertRaisesRegex(batch.Refused,"FENCE_CHANGED"):
            self.authority.check(force=True)

    def test_expiry_and_released_slot(self):
        self.sql("UPDATE agent_slots SET state='RELEASED'")
        with self.assertRaisesRegex(batch.Refused,"SLOT_CHANGED"):
            self.authority.check(force=True)
        self.sql("UPDATE agent_slots SET state='HELD'")
        with self.assertRaisesRegex(batch.Refused,"SLOT_CHANGED"):
            self.authority.check(force=True)
        fresh = batch.LiveAuthority(self.root,self.binding,SHA,producer_source=PRODUCER)
        self.sql("UPDATE worker_leases SET expires_at='2000-01-01T00:00:00+00:00'")
        with self.assertRaisesRegex(batch.Refused,"FENCE_CHANGED"):
            fresh.check(force=True)

    def test_replaced_attempt_or_ack(self):
        self.sql("INSERT INTO task_fencing VALUES('T','B',1)")
        with self.assertRaisesRegex(batch.Refused,"FENCE_CHANGED"):
            self.authority.check(force=True)
        self.sql("DELETE FROM task_fencing")
        self.authority = batch.LiveAuthority(self.root,self.binding,SHA,producer_source=PRODUCER)
        self.sql("UPDATE spawn_outbox SET host_actor_id='wrong'")
        with self.assertRaisesRegex(batch.Refused,"SLOT_CHANGED"):
            self.authority.check(force=True)

    def test_provider_and_original_process_creation(self):
        with self.assertRaisesRegex(batch.Refused,"PROVIDER_CHANGED"):
            batch.LiveAuthority(self.root,self.binding,"0"*64,producer_source=PRODUCER)
        with self.assertRaisesRegex(batch.Refused,"PRODUCER_CHANGED"):
            batch.LiveAuthority(self.root,self.binding,SHA,producer_source=dict(PRODUCER,sha256="0"*64))
        with patch.object(map_owner,"process_created",return_value=self.authority.creation+1):
            with self.assertRaisesRegex(batch.Refused,"OWNER_CREATION"):
                self.authority.check(force=True)

    def test_real_memory_guards_are_still_invoked(self):
        host = self.authority.native.host(self.root)
        for key,value,result in (("physical_available_bytes",0,"PHYSICAL_RESERVE"),
                    ("committed_bytes",host["commit_limit_bytes"],"COMMIT_RESERVE"),
                    ("disk_free_bytes",0,"DISK_RESERVE")):
            self.authority = batch.LiveAuthority(self.root,self.binding,SHA,producer_source=PRODUCER)
            with self.subTest(key=key), patch.object(self.authority.native,"host",return_value=dict(host,**{key:value})):
                with self.assertRaisesRegex(batch.Refused,result):
                    self.authority.check(force=True)

    def test_maps_refuse_wrong_setup_and_changed_toolchain(self):
        maps = batch.SharedMaps(self.root,self.authority)
        self.addCleanup(maps.close)
        setup = self.setup_ref(IDS[0],[self.a])
        compute = lambda ref: maps.compute("Example",self.inputs,ref,self.pinned,"prepare")
        with self.assertRaisesRegex(ValueError,"SETUP|JOURNAL"):
            compute(dict(setup,sha256="a"*64))
        maps.close()
        maps = batch.SharedMaps(self.root,self.authority)
        self.addCleanup(maps.close)
        compute(setup)
        self.inputs["toolchain"]["pinned"] = "drift"
        with self.assertRaisesRegex(ValueError,"TOOLCHAIN_CHANGED"):
            compute(setup)

    def test_dead_peer_returns_real_native_exit_and_refuses_ipc(self):
        from multiprocessing import Pipe
        parent, child = Pipe()
        self.addCleanup(parent.close)
        self.addCleanup(child.close)
        with subprocess.Popen([sys.executable,"-B","-c","raise SystemExit(17)"],
                              **build_resources.hidden_process_options()) as proc:
            created = batch.process_created(int(proc._handle))
            def live():
                batch.require(proc.poll() is None and batch.process_created(int(proc._handle)) == created,
                              "ORIGINAL_PEER_GONE")
            with self.assertRaisesRegex(batch.Refused,"ORIGINAL_PEER_GONE"):
                batch.receive(parent,live,self.authority.interval)
            self.assertEqual(proc.wait(),17)

    def test_owner_close_and_channel_close_drain_inflight_wait(self):
        import threading
        for close_owner in (True,False):
            with self.subTest(close_owner=close_owner), batch.Owner(self.root,IDS,self.authority).activate() as owner:
                options = build_resources.hidden_process_options()
                options["env"] = os.environ.copy()
                lane = batch.GrantChannel(owner,{},options)
                try:
                    with subprocess.Popen([sys.executable,"-I","-B","-S","-c","import sys;sys.stdin.buffer.read(1)"],
                                          stdin=subprocess.PIPE,**options) as proc:
                        lane.child.close()
                        identity = {"creation_filetime_100ns":batch.process_created(int(proc._handle))}
                        ready = threading.Event()
                        def wait_for_peer():
                            ready.set()
                            lane.serve(owner.descriptor,proc,identity)
                        lane.thread = owner.submit(wait_for_peer)
                        ready.wait()
                        if close_owner:
                            owner.close()
                        else:
                            lane.close()
                        self.assertTrue(lane.thread.done())
                        self.assertIn("ORIGINAL_SUPERVISOR_GONE",owner.maps.fallback)
                        proc.communicate(input=b"x")
                        self.assertEqual(proc.wait(),0)
                finally:
                    lane.close()

    def test_original_grants_over_two_real_supervisors(self):
        import builds, build_resources, sqlite3
        from datetime import datetime,timedelta,timezone
        from contextlib import closing
        ids=["B-20261121T073758Z-f1380961","B-20261121T095730Z-2ea86a71"]
        actual=Path.cwd().resolve()/".coord/state.sqlite"
        # Reproduce the original recorded job shapes only. Fixture grants/locks
        # and all mutable state stay inside the test's isolated directory.
        with closing(sqlite3.connect(actual.as_uri()+"?mode=ro",uri=True)) as src:
            src.row_factory=sqlite3.Row
            rows=[dict(src.execute("SELECT * FROM builds WHERE build_id=?",(b,)).fetchone()) for b in ids]
        (self.root/"tools/coordinator").mkdir(parents=True)
        database=self.root/".coord/state.sqlite"
        cx=sqlite3.connect(database)
        self.addCleanup(cx.close)
        cx.row_factory=sqlite3.Row
        cx.execute("CREATE TABLE builds ("+",".join('['+k+']' for k in rows[0])+")")
        cx.execute("CREATE TABLE events (event_id INTEGER PRIMARY KEY,task_id,run_id,payload,build_id,event_type)")
        apis=Path(builds.__file__).resolve().parent
        live=Path(build_resources.__file__).resolve().parent
        helper=Path(__file__).resolve()
        fixture_files=[self.setup_ref(ids[0],[self.a]),self.setup_ref(ids[1],[self.a,self.b])]
        owner=batch.Owner(self.root,tuple(ids),self.authority)
        self.addCleanup(owner.close)
        receipts=[]
        for row,ref in zip(rows,fixture_files):
            bid=row['build_id']
            row.update(state="RUNNING",tokens=1,pid=None)
            inputs=dict(self.inputs,toolchain={"pinned":"fixture","tools":{"lean":{"path":str(self.pinned/"bin/lean.exe")}}})
            inputs["derived_setup"]={"bytes":ref["bytes"],"sha256":ref["sha256"]}
            fingerprint=json.dumps({"class":"B2","target":row["validated_target"],"argv":[producer.TAG,row["validated_target"]],
                                    "direct_inputs":inputs},sort_keys=True)
            row['content_fingerprint']=fingerprint
            row['content_key']=batch.digest(json.loads(fingerprint))
            cx.execute("INSERT INTO builds VALUES ("+",".join('?' for k in row)+")",tuple(row.values()))
            attempt="ATTEMPT-"+row['run_id']
            expr=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat()
            cx.execute("INSERT INTO worker_leases(task_id,run_id,worker_id,lease_id,attempt_id,fencing_generation,state,expires_at,invalidated_at) VALUES (?,?,?,?,?,?,?,?,?)",(row['task_id'],row['run_id'],
                       row['worker_id'],row['lease_id'],attempt,0,"ACTIVE",expr,""))
            descriptor=owner.grant(row,cx)
            holder="BUILD:"+bid+":B2"
            self.assertTrue(builds.acquire_lean_resource_lock(self.root,holder))
            lock=builds._acquired_lean_resource_receipt(self.root,holder)
            try:
                cx.execute("INSERT INTO events(task_id,run_id,payload,build_id,event_type) VALUES (?,?,?,?,?)",
                           (row["task_id"],row["run_id"],json.dumps({"class":"B2","tokens":1,"drain":True,
                           "resource_lock_receipt":lock,"paid_input_batch":descriptor}),bid,"BUILD_GRANTED"))
                cx.commit()
                job=native_records.ordinary_job_context(row)
                jobfile=self.root/".coord"/(bid+".request.json")
                jobfile.write_text(json.dumps({"root":str(self.root),"job":job,"inputs":inputs,"snapshot":ref}))
                options=build_resources.hidden_process_options()
                options["env"]=os.environ.copy()
                lane=batch.GrantChannel(owner,job,options)
                try:
                    cmd=[sys.executable,"-B",str(helper),"channel-child",str(apis),str(live),str(jobfile)]
                    with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**options) as proc:
                        identity={"creation_filetime_100ns":batch.process_created(int(proc._handle))}
                        cx.execute("UPDATE builds SET pid=? WHERE build_id=?",(proc.pid,bid))
                        cx.commit()
                        lane.start(proc,identity)
                        stdout,stderr=proc.communicate()
                        self.assertEqual(proc.wait(),0,stderr)
                        maps=json.loads(stdout)
                        self.assertEqual(maps[0],maps[1])
                    lane.close()
                    self.assertEqual([p["phase"] for p in lane.phases],["prepare","finish"])
                    self.assertIsNotNone(maps[0],lane.phases)
                    self.assertEqual(lane.phases[0]["complete_map"],maps[0])
                    receipts.append(lane.phases)
                finally:
                    lane.close()
                cx.execute("UPDATE builds SET state='DONE',tokens=0 WHERE build_id=?",(bid,))
                cx.commit()
            finally:self.assertTrue(builds.release_lean_resource_lock(self.root,lock))
        self.assertEqual([v[0]["artifact_opens"] for v in receipts],[3,1])
        self.assertEqual([v[1]["whole_map_hits"] for v in receipts],[1,1])

if __name__=="__main__" and len(sys.argv)>1 and sys.argv[1]=="channel-child":
    data=json.loads(Path(sys.argv[4]).read_bytes())
    child=batch.ChildChannel(Path(data['root']),data['job'],os.environ)
    try:
        result=[child.request(phase,data['job']['validated_target'],data['inputs'],data['snapshot']) for phase in ("prepare","finish")]
        print(json.dumps(result))
    finally:child.pipe.close()
elif __name__=="__main__":
    unittest.main()
