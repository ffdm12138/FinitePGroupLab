import owned_native_records as native_records
"""Run with Python only, on Windows, from production or from this task's isolated staging directory."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT=Path.cwd().resolve()
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"tools/coordinator"))
def private_module(name):
    spec=importlib.util.spec_from_file_location("under_test_"+name,HERE/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
v=private_module("prelaunch_native_recovery_r12")
g=private_module("scoped_leaf_producer_r12")
def digest_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def gate_subject(directory):
    # Only mathematical job rendering is replaced by a small synthetic fixture. Windows handles and SQL are real.
    home=Path(directory)
    q=sqlite3.connect(home/"fixture.sqlite")
    q.row_factory=sqlite3.Row
    def read():
        row=q.execute("SELECT * FROM jobs").fetchone()
        if not (home/"entered").exists():
            (home/"entered").write_text(str(os.getpid()))
        return row
    job={"build_id":"fixture"}
    try:
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(patch("native_records.ordinary_job_context",return_value=job))
            if (home/"race.enabled").exists():
                original_open=Path.open
                class Interleave:
                    def __init__(self,stream):self.stream=stream
                    def __enter__(self):self.stream.__enter__();return self
                    def __exit__(self,*exc):return self.stream.__exit__(*exc)
                    def fileno(self):return self.stream.fileno()
                    def read(self,*args):
                        raw=self.stream.read(*args)
                        (home/"read.window").write_text("original bytes read")
                        limit=time.monotonic()+8
                        while not (home/"writer.finished").exists() and time.monotonic()<limit:time.sleep(.01)
                        return raw
                def controlled(path,*args,**kwargs):
                    stream=original_open(path,*args,**kwargs)
                    if args==("rb",) and path.name=="fixture.ordinary.controller.json" and not (home/"read.window").exists():
                        return Interleave(stream)
                    return stream
                stack.enter_context(patch.object(Path,"open",controlled))
            row=g._controller_gate(home,job,read(),read,12)
        outcome={"pid":row["pid"],"result":"COMMITTED"}
    except Exception as exc:
        outcome={"result":str(exc)}
    finally:
        q.close()
    (home/"outcome").write_text(json.dumps(outcome))

def abandoning_controller(directory):
    home=Path(directory);db=sqlite3.connect(home/"fixture.sqlite")
    db.execute("CREATE TABLE jobs(state TEXT,tokens INTEGER,pid INTEGER)")
    db.execute("INSERT INTO jobs VALUES('RUNNING',1,NULL)");db.commit();db.close()
    side=home/".coord/build_exit";side.mkdir(parents=True)
    (side/"fixture.ordinary.context.json").write_text(json.dumps({"controller_pid":os.getpid(),
        "job":{"build_id":"fixture"},"cwd":str(home),"wait_sync":False,"inputs_before":[]}))
    subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"gate-subject",directory],
                     stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                     creationflags=subprocess.CREATE_NO_WINDOW)
    deadline=time.monotonic()+12
    while not (home/"entered").exists() and time.monotonic()<deadline: time.sleep(.02)
    time.sleep(.25)


class GateTests(unittest.TestCase):
    def exercise(self,delay,action,sync=False):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d); db=sqlite3.connect(home/"fixture.sqlite")
            db.execute("CREATE TABLE jobs(state TEXT,tokens INTEGER,pid INTEGER)")
            db.execute("INSERT INTO jobs VALUES('RUNNING',1,NULL)");db.commit()
            side=home/".coord/build_exit";side.mkdir(parents=True)
            (side/"fixture.ordinary.context.json").write_text(json.dumps({
                "controller_pid":os.getpid() if action!="foreign_controller" else 4,
                "job":{"build_id":"fixture"},"cwd":str(home),"wait_sync":sync,"inputs_before":[]}))
            if action=="interleaved":(home/"race.enabled").touch()
            p=subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"gate-subject",d],
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                until=time.monotonic()+15
                while not (home/"entered").exists() and time.monotonic()<until:
                    time.sleep(.025)
                self.assertTrue((home/"entered").exists(),"private real supervisor did not start")
                time.sleep(delay)
                if action in ("ok","wrong_pid","bad_handoff","interleaved","oversize"):
                    db.execute("UPDATE jobs SET pid=?",(os.getpid() if action=="wrong_pid" else p.pid,))
                if action=="cancel":
                    db.execute("UPDATE jobs SET state='FAILED'")
                db.commit()
                if action in ("ok","bad_handoff","interleaved","oversize") and not sync:
                    def persist(suffix,obj):
                        path=side/("fixture."+suffix+".json")
                        with path.open("xb") as f:
                            f.write(json.dumps(obj).encode());f.flush();os.fsync(f.fileno())
                        return v.api._ordinary_lean_read(home,path)[1]
                    ctx=v.api._ordinary_lean_read(home,side/"fixture.ordinary.context.json")[1]
                    launch=persist("ordinary.supervisor.launch",dict(native_identity={"pid":p.pid},context_sha256=ctx["sha256"],supervisor_pid=p.pid))
                    handoff=persist("ordinary.handoff",dict(schema="ORDINARY_LEAN_ASYNC_HANDOFF_V2",
                        supervisor_launch=launch,context_sha256=ctx["sha256"],supervisor_pid=p.pid,pid_commit="COMMITTED",
                        supervisor_exit_observed=False,ownership="RUNNER_OWNS_NATIVE_LEAN_HEAD" if action!="bad_handoff" else "OTHER"))
                    time.sleep(.25)
                    self.assertIsNone(p.poll(),(home/"outcome").read_text() if (home/"outcome").exists() else "supervisor advanced before completed handoff")
                    if action=="oversize":
                        (side/"fixture.ordinary.controller.json").write_bytes(b" "*(262144+1))
                    else:
                        persist("ordinary.controller",dict(schema="ORDINARY_LEAN_CONTROLLER_RESULT_V2",state="HANDED_OFF",
                        job={"build_id":"fixture"},context=ctx,errors=[],pid_committed=True,supervisor_pid=p.pid,
                        inputs_after=[],supervisor_creation_identity={"pid":p.pid},launch=launch,handoff=handoff))
                    if action=="interleaved":
                        deadline=time.monotonic()+8
                        while not (home/"read.window").exists() and time.monotonic()<deadline:time.sleep(.01)
                        self.assertTrue((home/"read.window").exists(),"genuine read window not reached")
                        with (side/"fixture.ordinary.controller.json").open("ab") as stream:
                            stream.write(b"\n");stream.flush();os.fsync(stream.fileno())
                        (home/"writer.finished").touch()
                out,err=p.communicate(timeout=15)
                self.assertEqual(p.returncode,0,(out,err))
                return json.loads((home/"outcome").read_text()),p.pid
            finally:
                if p.poll() is None:
                    p.terminate();p.wait(timeout=5)
                db.close()
    def test_real_windows_7_5_second_committed_handoff(self):
        verdict,pid=self.exercise(7.5,"ok");self.assertEqual(verdict,{"result":"COMMITTED","pid":pid})
    def test_synchronous_commit_needs_no_asynchronous_handoff_file(self):
        verdict,pid=self.exercise(.25,"ok",True);self.assertEqual(verdict["pid"],pid)
    def test_foreign_pid(self):
        self.assertIn("FOREIGN_SUPERVISOR",self.exercise(.25,"wrong_pid")[0]["result"])
    def test_cancelled_job(self):
        self.assertIn("JOB_CHANGED",self.exercise(.25,"cancel")[0]["result"])
    def test_real_ntfs_change_during_bounded_result_read(self):
        result,pid=self.exercise(.2,"interleaved")
        self.assertEqual(result,{"result":"COMMITTED","pid":pid})
    def test_bounded_reader_stable_oversize_fails_immediately(self):
        self.assertIn("ORDINARY_LEAN_V2:REGULAR_FILE_SIZE",self.exercise(.2,"oversize")[0]["result"])
    def test_crossed_async_handoff(self):
        self.assertIn("DURABLE_ASYNC_PID_HANDOFF",self.exercise(.25,"bad_handoff")[0]["result"])
    def test_real_controller_exit_without_commit(self):
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),"abandon",d],
                        stdin=subprocess.DEVNULL,capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=20)
            self.assertEqual(p.returncode,0,p.stderr)
            outcome=Path(d)/"outcome";deadline=time.monotonic()+12
            while not outcome.exists() and time.monotonic()<deadline: time.sleep(.02)
            self.assertTrue(outcome.exists())
            self.assertIn(json.loads(outcome.read_text())["result"],["DIRECT_LEAF:CONTROLLER_ENDED_WITHOUT_PID_COMMIT",
                                                                   "DIRECT_LEAF:CONTROLLER_GONE_OR_REUSED"])
    def test_wrong_controller(self):
        self.assertIn("ORIGINAL_CONTROLLER_PARENT",self.exercise(0,"foreign_controller")[0]["result"])

def fixture_inventory():
    parent={"p":100,"q":0,"t":"10","n":"services.exe","e":None,"c":None}
    own=dict(parent,p=os.getpid(),q=100,t="20",n="python.exe",e="C:/Python/python.exe",c="python service.py")
    probe=dict(parent,p=200,q=os.getpid(),t="30",n="powershell.exe",e="C:/Windows/powershell.exe",c="powershell -command probe")
    w=dict(parent,p=14692,q=15204,t="134396775360779450",n="python.exe",e=r"C:\ProgramData\miniconda3\python.exe")
    w["c"]=" ".join([w["e"],"-B","-X","utf8",str(ROOT/v.WATCHER),v.LABEL,"drain","--build-id",v.BID,"--duration","4"])
    system=r"C:\Windows\system32\conhost.exe"
    con=dict(parent,p=16448,q=14692,t="134396775360846370",n="conhost.exe",e=system,c=chr(92)+"??"+chr(92)+system+" 0x4")
    return {"processes":[parent,own,probe,w,con],"probe":200}
class InventoryTests(unittest.TestCase):
    def test_retains_original_watcher_pids_and_console(self):
        inv=fixture_inventory();result=v.validate_inventory(ROOT,inv)
        self.assertEqual(result["total_processes"],5);self.assertEqual(result["watcher"][0]["pid"],14692)
    def reject(self,change):
        inv=fixture_inventory();change(inv["processes"])
        with self.assertRaises(ValueError):v.validate_inventory(ROOT,inv)
    def test_wrong_watcher_image(self):self.reject(lambda rows:rows[-2].update(e="C:/other/python.exe"))
    def test_watcher_pid_reused(self):self.reject(lambda rows:rows[-2].update(t="134396775360779451"))
    def test_changed_watcher_args(self):self.reject(lambda rows:rows[-2].update(c=rows[-2]["c"]+" --extra"))
    def test_other_watcher_child(self):self.reject(lambda rows:rows.append(dict(rows[-1],p=9)))
    def test_console_grandchild(self):self.reject(lambda rows:rows.append(dict(rows[-1],p=9,q=16448)))
    def test_other_pid_contains_marker(self):self.reject(lambda rows:rows[1].update(c=v.BID))
    def test_unknown_descendant(self):self.reject(lambda rows:rows.append(dict(rows[0],p=10,q=3960,t="134396775999999999")))
    def test_orphan(self):self.reject(lambda rows:rows.append(dict(rows[0],p=10,q=66666,t="134396775999999999")))
    def test_foreign_compiler(self):self.reject(lambda rows:rows.append(dict(rows[0],p=10,n="lake.exe")))
    def test_reused_original_pid(self):self.reject(lambda rows:rows.append(dict(rows[0],p=3960)))
    def test_missing_timestamp(self):self.reject(lambda rows:rows[0].update(t=None))

class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        (self.root/"tools/coordinator").mkdir(parents=True);(self.root/".coord/fresh_artifacts").mkdir(parents=True)
        # This DB and exact Windows lock live inside the isolated private fixture.
        self.db=sqlite3.connect(self.root/"fixture.sqlite",isolation_level=None);self.db.row_factory=sqlite3.Row
        self.db.executescript("""CREATE TABLE builds(build_id TEXT PRIMARY KEY,state TEXT,tokens INTEGER,pid INTEGER,exit_code INTEGER,finished_at TEXT);
             CREATE TABLE events(event_id INTEGER PRIMARY KEY,build_id TEXT,event_type TEXT,task_id TEXT,run_id TEXT,agent TEXT,payload TEXT);
             CREATE TABLE worker_leases(lease_id TEXT,run_id TEXT,task_id TEXT,state TEXT,expires_at TEXT,invalidated_at TEXT);""")
        self.db.execute("INSERT INTO builds VALUES(?, 'RUNNING',1,3960,NULL,'')",(v.BID,))
        row=dict(self.db.execute("SELECT * FROM builds").fetchone())
        self.rowsha=v.DIGEST(row)
        self.path=v.locks.build_lock_path(self.root)
        # The production acquisition guard expects its canonical ledger if .coord exists.
        # Use the same exclusive inode/handle primitive on the isolated path; only prepared-slot lookup is mocked.
        with patch.object(v.locks,"_unsettled_native_preparation",return_value=False):
            self.receipt=v.locks.acquire(self.path,"BUILD:"+v.BID+":B2")
        self.assertIsNotNone(self.receipt)
        self.facts={"lock":self.receipt,"row_sha256":self.rowsha,"grant_sha256":v.GRANT_SHA,"scope":{"sha256":v.SPEC_SHA},
                    "original_lean_exit":None,"supervisor_reported_rc":2}
        self.owner={"run_id":"G0","worker_id":"/root/recovery","fencing_generation":0,"issued_at":"2026-11-20T10:00:00Z","lease_id":"L0"}
        def event(db,root,kind,owner,body):
            return db.execute("INSERT INTO events(build_id,event_type,task_id,run_id,agent,payload) VALUES(?,'PROGRESS',?,?, 'main',?)",
                       (v.BID,v.REPAIR,owner["run_id"],json.dumps(dict(body,kind=kind,repair_owner=dict(owner))))).lastrowid
        for p in (patch.object(v,"ROW_SHA",self.rowsha),patch.object(v,"current_owner",side_effect=lambda c:dict(self.owner)),
                  patch.object(v,"sealed_files",return_value=self.facts),patch.object(v,"observe",return_value=[{},{}]),
                  patch.object(v,"record",side_effect=event)):
            p.start();self.addCleanup(p.stop)
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def go(self,phase,e=None,seal=None,commit=True):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            result=v.prelaunch_transition(self.root,self.db,phase,seal if seal is not None else v.DIGEST(self.facts),e)
            self.db.execute("COMMIT" if commit else "ROLLBACK");return result
        except Exception:
            self.db.execute("ROLLBACK");raise
    def test_crash_before_first_commit_leaves_resource(self):
        self.go("prepare",commit=False);self.assertTrue(self.path.exists());self.assertEqual(self.db.execute("SELECT tokens FROM builds").fetchone()[0],1)
    def test_retries_preserve_resource_and_original_event(self):
        e=self.go("prepare")["event_id"];self.assertEqual(self.go("prepare")["event_id"],e)
        self.assertTrue(self.path.exists());self.assertEqual(self.db.execute("SELECT state,tokens,exit_code FROM builds").fetchone()[:],("FAILED",0,2))
        end=self.go("settle",e);self.assertFalse(self.path.exists());self.assertEqual(self.go("settle",e)["event_id"],end["event_id"])
    def test_crash_after_rename_then_foreign_holder_is_untouched(self):
        e=self.go("prepare")["event_id"];self.go("settle",e,commit=False);self.assertFalse(self.path.exists())
        self.path.write_bytes(b"FOREIGN");ident=self.path.stat().st_ino
        end=self.go("settle",e);self.assertEqual(end["phase"],"SETTLED");self.assertEqual(self.path.stat().st_ino,ident)
        self.assertEqual(self.path.read_bytes(),b"FOREIGN")
    def test_foreign_inode_before_rename_refused(self):
        e=self.go("prepare")["event_id"];self.path.rename(self.path.with_suffix(".original"));self.path.write_bytes(b"FOREIGN")
        with self.assertRaises(ValueError):self.go("settle",e)
        self.assertEqual(self.path.read_bytes(),b"FOREIGN")
    def test_competing_token_refused(self):
        self.db.execute("INSERT INTO builds VALUES('other','RUNNING',1,77,NULL,'')")
        with self.assertRaises(ValueError):self.go("prepare")
    def test_wrong_seal_refused(self):
        with self.assertRaises(ValueError):self.go("prepare",seal="0"*64)
    def test_wrong_preparation_refused(self):
        e=self.go("prepare")["event_id"]
        with self.assertRaises(ValueError):self.go("settle",e+1)
    def test_new_fence_needs_original_closed_and_explicit_adoption(self):
        e=self.go("prepare")["event_id"];self.owner.update(run_id="G1",fencing_generation=1,issued_at="2026-11-20T11:00:00Z",lease_id="L1")
        with self.assertRaises(ValueError):self.go("settle",e)
        with self.assertRaises(ValueError):self.go("prepare",e)
        self.db.execute("INSERT INTO worker_leases VALUES('L0','G0',?,'INVALIDATED','2026-11-20T12:00:00Z','2026-11-20T11:00:00Z')",(v.REPAIR,))
        with self.assertRaises(ValueError):self.go("prepare",e)
        self.db.execute("UPDATE worker_leases SET invalidated_at='2026-11-20T10:59:59Z'")
        e2=self.go("prepare",e)["event_id"];self.assertGreater(e2,e);self.assertEqual(self.go("settle",e2)["phase"],"SETTLED")
    def test_changed_row_refused(self):
        self.db.execute("UPDATE builds SET pid=123")
        with self.assertRaises(ValueError):self.go("prepare")
    def test_no_preparation_cannot_settle(self):
        with self.assertRaises(ValueError):self.go("settle",1)
    def test_wrong_actor(self):
        from types import SimpleNamespace
        self.assertEqual(v.cmd_recover_prelaunch(SimpleNamespace(actor="worker",_control_plane="worker")),1)

if __name__=="__main__":
    if sys.argv[1:2]==["gate-subject"]:gate_subject(sys.argv[2])
    elif sys.argv[1:2]==["abandon"]:abandoning_controller(sys.argv[2])
    else:unittest.main()
