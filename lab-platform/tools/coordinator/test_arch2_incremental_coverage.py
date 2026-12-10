"""Isolated control-plane fixtures, never native or mathematical PASS evidence."""
from contextlib import contextmanager, redirect_stdout, redirect_stderr
import argparse
import io as output_io
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import arch2_acceptance as authority
import arch2_incremental_coverage as inc
import arch2_replay_settlement as io
import build_neg_cache as cache
import build_neg_cache_admin as admin
import build_resources as resources
import builds
import core


class IsolatedMain(unittest.TestCase):
    def setUp(self):
        base=Path(os.environ["R11_TEST_TMP_ROOT"]).resolve()
        base.mkdir(parents=True,exist_ok=True)
        self.tmp=tempfile.TemporaryDirectory(prefix="arch2-",dir=base)
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        source=Path(admin.__file__).resolve().parent
        self.source=source
        for relative in admin.RECLASSIFY_IMPL:
            path=self.root/relative;path.parent.mkdir(parents=True,exist_ok=True)
            name=Path(relative).name
            origin=source/name
            if not origin.is_file():
                origin=Path(core.__file__).resolve().parent/name
            shutil.copyfile(origin,path)
        spec=importlib.util.spec_from_file_location("isolated_cache_admin",self.root/admin.MODULE)
        self.admin=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.admin)
        (self.root/".coord").mkdir()
        self.conn=sqlite3.connect(self.root/".coord/state.sqlite");self.conn.row_factory=sqlite3.Row
        self.addCleanup(self.conn.close)
        schema=Path(core.__file__).resolve().with_name("schema.sql")
        self.conn.executescript(schema.read_text(encoding="utf-8"))
        cache.ensure_schema(self.conn)
        self.now=datetime.now(timezone.utc)
        self.identity={"task_id":"TASK-FIXTURE","run_id":"RUN-FIXTURE","worker_id":"/fixture/author",
            "lease_id":"LEASE-FIXTURE","fencing_generation":1,"attempt_id":"ATTEMPT-FIXTURE"}
        self.conn.execute("INSERT INTO tasks(task_id,state,owner_run_id,heartbeat,write_set) VALUES(?,?,?,?,?)",
            ("TASK-FIXTURE","RUNNING","RUN-FIXTURE",self.now.isoformat(),json.dumps([inc.MAIN])))
        self.conn.execute("INSERT INTO worker_leases(lease_id,task_id,run_id,worker_id,lease_token_sha256,"
            "state,issued_at,expires_at,last_heartbeat,fencing_generation,attempt_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            ("LEASE-FIXTURE","TASK-FIXTURE","RUN-FIXTURE","/fixture/author","0"*64,"ACTIVE",
             (self.now-timedelta(minutes=1)).isoformat(),(self.now+timedelta(minutes=15)).isoformat(),
             self.now.isoformat(),1,"ATTEMPT-FIXTURE"))
        self.conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)",
                          ("TASK-FIXTURE",1,"ATTEMPT-FIXTURE"))
        for key,value in ((core.EXECUTION_TRANSITION_STATE_META,"STABLE"),
                          (core.EXECUTION_TRANSITION_TARGET_META,"")):
            self.conn.execute("INSERT INTO meta(key,value) VALUES(?,?)",(key,value))
        self.bid="B-20261117T000000Z-00000001"
        self.conn.execute("INSERT INTO builds(build_id,task_id,run_id,state,exit_code,build_kind,content_key,tokens,"
                          "class,cost,target_key,cmd,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (self.bid,"TASK-OLD","RUN-OLD","FAILED",1,"LEAN_FILE","fixture-content",0,
                           "B1",1,"fixture-target","[]",self.now.isoformat()))
        self.before={"content_key":"fixture-content","target_key":"fixture-target",
            "fail_class":cache.FAIL_LEAN_PROOF,"cmd":"[\"lake\",\"env\",\"lean\",\"fixture.lean\"]",
            "fingerprint_json":"{}","last_failed_at":"2026-01-01T00:00:00Z","last_exit_code":1,"refuse_count":3}
        fields=list(self.before)
        self.conn.execute("INSERT INTO build_neg_cache("+",".join(fields)+") VALUES("+",".join("?" for _ in fields)+")",
                          [self.before[k] for k in fields])
        self.conn.commit()
        self.original=dict(self.conn.execute("SELECT * FROM builds").fetchone())
        wait=self.write(".coord/build_exit/"+self.bid+".ordinary.wait.json",
            {"basis":"ORIGINAL_POPEN_WAIT","actual_child_exit_code":1})
        stderr=self.write_raw(".coord/build_exit/"+self.bid+".stderr",b"INTERNAL PANIC: out of memory\n")
        self.value={"schema":admin.RECLASSIFY_SCHEMA,"issued_at":(self.now-timedelta(minutes=1)).isoformat(),
            "expires_at":(self.now+timedelta(minutes=10)).isoformat(),"execution_context":self.identity,
            "output":inc.MAIN+"fixture_cache_result.json","build_id":self.bid,
            "expected_build_sha256":io.digest(self.original),"expected_cache_row":self.before,
            "original_wait":wait,"stderr":stderr,"reason":"Synthetic isolated OOM-class fixture",
            "implementation_refs":[io.reference(self.root,p) for p in sorted(admin.RECLASSIFY_IMPL)]}
        self.freeze(admin.RECLASSIFY_AUTH)
        self.terminal={"terminal":True,"child_returncode":1,"original_wait":wait}

    def write_raw(self,relative,raw):
        p=self.root/relative;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        return io.reference(self.root,relative)

    def write(self,relative,value):
        return self.write_raw(relative,io.canonical(value)+b"\n")

    def freeze(self,kind):
        self.request=self.write(inc.MAIN+"fixture_request.json",self.value)
        payload={"kind":kind,"request":self.request,"execution_context":self.identity}
        self.conn.execute("INSERT OR REPLACE INTO events(event_id,ts,event_type,task_id,run_id,agent,payload)"
            " VALUES(?,?,?,?,?,?,?)",(100,self.now.isoformat(),"PROGRESS","TASK-FIXTURE","RUN-FIXTURE",
                                     "main",json.dumps(payload)))
        self.conn.commit()

    def repair(self):
        # Explicit synthetic terminal seam; actual native probes are separate evidence.
        with patch.object(builds,"_ordinary_lean_terminal_observation",return_value=deepcopy(self.terminal)):
            return self.admin.reclassify_oom(self.root,self.request,100)

    def current(self):
        return dict(self.conn.execute("SELECT * FROM build_neg_cache").fetchone())

    def assert_original(self):
        self.assertEqual(dict(self.conn.execute("SELECT * FROM builds").fetchone()),self.original)
        self.assertEqual(io.exact_json(io.read_ref(self.root,self.value["original_wait"]))["actual_child_exit_code"],1)

    def test_exact_cas_preserves_original_and_replays_once(self):
        result=self.repair()
        self.assertFalse(result["idempotent"])
        self.assertEqual(self.current(),dict(self.before,fail_class=cache.FAIL_ENV_RESOURCE))
        self.assert_original()
        replay=self.repair()
        self.assertTrue(replay["idempotent"])
        self.assertEqual(replay["event_id"],result["event_id"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events WHERE build_id=?",(self.bid,)).fetchone()[0],1)
        # This historical failure timestamp remains old; transient TTL is not restarted.
        self.assertEqual(self.current()["last_failed_at"],"2026-01-01T00:00:00Z")

    def test_stale_cache_row_refuses_without_rewriting_build(self):
        self.conn.execute("UPDATE build_neg_cache SET refuse_count=4");self.conn.commit()
        with self.assertRaisesRegex(ValueError,"CACHE_EXACT_CAS_MISMATCH"):
            self.repair()
        self.assertEqual(self.current()["fail_class"],cache.FAIL_LEAN_PROOF);self.assert_original()
        self.assertFalse((self.root/self.value["output"]).exists())

    def test_wrong_fence_owner_and_expiry_refuse(self):
        for sql in ("UPDATE task_fencing SET fencing_generation=2",
                    "UPDATE tasks SET owner_run_id='OTHER'",
                    "UPDATE worker_leases SET expires_at='2020-01-01T00:00:00Z'"):
            with self.subTest(sql=sql):
                self.conn.execute("SAVEPOINT changed")
                self.conn.execute(sql);self.conn.commit()
                with self.assertRaises(ValueError):self.repair()
                self.conn.execute("UPDATE task_fencing SET fencing_generation=1")
                self.conn.execute("UPDATE tasks SET owner_run_id='RUN-FIXTURE'")
                self.conn.execute("UPDATE worker_leases SET expires_at=?",
                                  ((self.now+timedelta(minutes=15)).isoformat(),));self.conn.commit()
        self.assertEqual(self.current(),self.before);self.assert_original()

    def test_wrong_main_event_refuses(self):
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=100");self.conn.commit()
        with self.assertRaisesRegex(ValueError,"MAIN_AUTHORIZATION_EVENT"):
            self.repair()
        self.assertEqual(self.current(),self.before)

    def test_nonoom_diagnostic_and_changed_wait_refuse(self):
        self.value["stderr"]=self.write_raw(self.value["stderr"]["path"],b"type mismatch\n")
        self.freeze(admin.RECLASSIFY_AUTH)
        with self.assertRaisesRegex(ValueError,"CACHE_GENUINE_OOM_DIAGNOSTIC_REQUIRED"):
            self.repair()
        self.value["stderr"]=self.write_raw(self.value["stderr"]["path"],b"out of memory\n")
        self.value["original_wait"]=self.write(self.value["original_wait"]["path"],
            {"basis":"ORIGINAL_POPEN_WAIT","actual_child_exit_code":0})
        self.freeze(admin.RECLASSIFY_AUTH)
        with self.assertRaisesRegex(ValueError,"CACHE_ORIGINAL_WAIT_NOT_AUTHENTIC"):
            self.repair()
        self.assertEqual(self.current(),self.before)

    def test_unknown_or_zero_terminal_never_reclassifies(self):
        for terminal in ({"terminal":False,"child_returncode":None},
                         {"terminal":True,"child_returncode":0}):
            with self.subTest(terminal=terminal):
                self.terminal={**self.terminal,**terminal}
                with self.assertRaisesRegex(ValueError,"CACHE_ORIGINAL_WAIT_NOT_AUTHENTIC"):
                    self.repair()
        self.assertEqual(self.current(),self.before);self.assert_original()

    def test_immutable_build_cas_and_receipt_conflict(self):
        self.conn.execute("UPDATE builds SET exit_code=7");self.conn.commit()
        with self.assertRaisesRegex(ValueError,"CACHE_BUILD_IMMUTABLE_BINDING"):self.repair()
        self.conn.execute("UPDATE builds SET exit_code=1");self.conn.commit()
        self.write_raw(self.value["output"],b"conflicting receipt")
        with self.assertRaises(ValueError):self.repair()
        self.assertEqual(self.current(),self.before);self.assert_original()

    def test_v1_request_cannot_mutate_through_relocated_writer(self):
        self.value["schema"]=cache.RECLASSIFY_SCHEMA
        self.freeze(admin.RECLASSIFY_AUTH)
        with self.assertRaisesRegex(ValueError,"CACHE_RECLASSIFY_SCHEMA_REASON"):
            self.repair()
        self.assertEqual(self.current(),self.before);self.assert_original()
        self.assertFalse((self.root/self.value["output"]).exists())

    def test_v1_authorization_cannot_authorize_v2_request(self):
        self.freeze(cache.RECLASSIFY_AUTH)
        with self.assertRaisesRegex(ValueError,"MAIN_AUTHORIZATION_EVENT"):
            self.repair()
        self.assertEqual(self.current(),self.before);self.assert_original()

    def test_v1_source_vector_cannot_omit_relocated_writer(self):
        self.value["implementation_refs"]=[io.reference(self.root,p) for p in sorted(cache.RECLASSIFY_IMPL)]
        self.freeze(admin.RECLASSIFY_AUTH)
        with self.assertRaisesRegex(ValueError,"CACHE_IMPLEMENTATION_SET"):
            self.repair()
        self.assertEqual(self.current(),self.before);self.assert_original()
        self.assertFalse((self.root/self.value["output"]).exists())

    def test_relocated_writer_source_drift_refuses_without_mutation(self):
        path=self.root/admin.MODULE
        path.write_bytes(path.read_bytes()+b"\n# changed after authorization\n")
        with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):
            self.repair()
        self.assertEqual(self.current(),self.before);self.assert_original()
        self.assertFalse((self.root/self.value["output"]).exists())

    def test_v2_writer_preserves_historical_result_reader_contract(self):
        result=self.repair()
        self.assertEqual(result["schema"],cache.RECLASSIFY_RESULT)
        self.assertEqual(io.exact_json(io.read_ref(self.root,result["request"]))["schema"],admin.RECLASSIFY_SCHEMA)
        historical=inc.cache_gate(self.root,self.conn,{"cache_reclassification":result["receipt"]})
        self.assertEqual(historical["receipt"],result["receipt"])
        self.assertEqual(historical["event_id"],result["event_id"])
        self.assertEqual(historical["original_build_failed_actual_exit"],1)
        self.assert_original()

    def test_frozen_v1_source_and_receipt_labels_are_unchanged(self):
        self.assertEqual(cache.RECLASSIFY_SCHEMA,"BUILD_NEG_CACHE_RECLASSIFICATION_REQUEST_V1")
        self.assertEqual(cache.RECLASSIFY_AUTH,"BUILD_NEG_CACHE_RECLASSIFICATION_AUTHORIZED_V1")
        self.assertEqual(cache.RECLASSIFY_RESULT,"BUILD_NEG_CACHE_RECLASSIFICATION_RESULT_V1")
        self.assertEqual(cache.RECLASSIFY_IMPL,frozenset({
            "tools/coordinator/build_neg_cache.py","tools/coordinator/arch2_acceptance.py",
            "tools/coordinator/main_cli.py","tools/coordinator/builds.py","tools/coordinator/build_resources.py"}))
        self.assertTrue(cache.RECLASSIFY_IMPL < admin.RECLASSIFY_IMPL)
        self.assertIn(admin.MODULE,admin.RECLASSIFY_IMPL)
        self.assertIn("tools/coordinator/arch2_replay_settlement.py",admin.RECLASSIFY_IMPL)
        self.assertIn("tools/coordinator/core.py",admin.RECLASSIFY_IMPL)

    def test_main_cli_routes_cache_repair_to_main_admin(self):
        import main_cli
        args=main_cli.build_parser().parse_args(["build-neg-cache-reclassify",
            "--request",self.request["path"],"--authorization-event","100"])
        self.assertIs(args.func,admin.cmd_reclassify_oom)
        self.assertEqual(args.authorization_event,100)

    def test_worker_cannot_enter_main_cache_writer(self):
        args=argparse.Namespace(_control_plane="worker",actor="worker",root=str(self.root),
            db=str(self.root/".coord/state.sqlite"),request=self.request["path"],authorization_event=100)
        with patch.object(self.admin,"reclassify_oom",side_effect=AssertionError("worker entered writer")), \
             redirect_stdout(output_io.StringIO()),redirect_stderr(output_io.StringIO()):
            self.assertNotEqual(self.admin.cmd_reclassify_oom(args),0)
        self.assertEqual(self.current(),self.before);self.assert_original()

    def test_wrong_database_cannot_enter_main_cache_writer(self):
        wrong=self.root/"other.sqlite"
        args=argparse.Namespace(_control_plane="main",actor="main",root=str(self.root),
            db=str(wrong),request=self.request["path"],authorization_event=100)
        with patch.object(self.admin,"reclassify_oom",side_effect=AssertionError("wrong database entered writer")), \
             redirect_stdout(output_io.StringIO()),redirect_stderr(output_io.StringIO()):
            self.assertNotEqual(self.admin.cmd_reclassify_oom(args),0)
        self.assertFalse(wrong.exists())
        self.assertEqual(self.current(),self.before);self.assert_original()

    def prepare_issuer(self):
        for relative in inc.IMPLEMENTATIONS:
            path=self.root/relative;path.parent.mkdir(parents=True,exist_ok=True)
            origin=self.source/Path(relative).name
            if not origin.is_file():origin=Path(core.__file__).resolve().parent/Path(relative).name
            path.write_bytes(origin.read_bytes() if origin.is_file() else b"# synthetic unexecuted dependency\n")
        spec=importlib.util.spec_from_file_location("isolated_incremental",self.root/inc.MODULE)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        registry=self.write(inc.REGISTRY,{"assets":[{"asset_id":"PAID"},{"asset_id":"UNPAID"}]})
        self.value={"schema":inc.SCHEMA,"issued_at":(self.now-timedelta(minutes=1)).isoformat(),
            "expires_at":(self.now+timedelta(minutes=10)).isoformat(),"execution_context":self.identity,
            "output":inc.MAIN+"fixture_arch2_result.json","registry":registry,
            "selected_assets":[{"asset_id":"PAID","profile":"CURRENT_MATH_ASSET_V2",
                                "contract_sha256":"1"*64,"scope_sha256":"2"*64}],
            "resource_acceptance":{"synthetic":"patched component"},
            "resource_acceptance_event":200,"cache_reclassification":{"synthetic":"patched component"},
            "implementation_refs":[io.reference(self.root,p) for p in sorted(inc.IMPLEMENTATIONS)]}
        self.freeze(inc.AUTH)
        return module

    def test_new_issuer_uses_real_main_authority_and_audited_finite_composition(self):
        module=self.prepare_issuer()
        scope={"asset_count":2,"asset_ids":["PAID","UNPAID"],
               "partition":{"QUALIFIED":["PAID"],"FORMAL_UNPAID":["UNPAID"],"EXCLUDED_WITH_REASON":[]}}
        with patch.object(module,"resource_gate",return_value={"SYNTHETIC_COMPOSITION_ONLY":True}), \
             patch.object(module,"cache_gate",return_value={"SYNTHETIC_COMPOSITION_ONLY":True}), \
             patch.object(module,"canonical_scope",return_value=(scope,[])):
            result=module.issue(self.root,self.request,100)
        self.assertEqual(result["decision"],"ARCH2_FINAL_ACCEPTED")
        self.assertEqual(result["components"]["canonical_scope"]["asset_count"],2)
        self.assertFalse(result["ARCH7_FINAL_ACCEPTED"])
        self.assertFalse(result["whole_environment_qualified"])
        event=self.conn.execute("SELECT * FROM events WHERE event_id=?",(result["event_id"],)).fetchone()
        self.assertEqual(event["agent"],"main")
        self.assertEqual(json.loads(event["payload"])["receipt"],result["receipt"])
        self.assertEqual(json.loads(event["payload"])["stage_transition"],"NONE")

    def test_new_issuer_rejects_changed_implementation_or_unauthorized_event(self):
        module=self.prepare_issuer()
        target=self.root/"tools/coordinator/build_resources.py"
        old=target.read_bytes();target.write_bytes(old+b"\n# changed after authorization\n")
        with self.assertRaisesRegex(ValueError,"REFERENCE_CHANGED"):
            module.issue(self.root,self.request,100)
        target.write_bytes(old)
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=100");self.conn.commit()
        with self.assertRaisesRegex(ValueError,"MAIN_AUTHORIZATION_EVENT"):
            module.issue(self.root,self.request,100)
        self.assertFalse((self.root/self.value["output"]).exists())

    def test_unmonitored_kinds_defer_without_native_or_policy_read(self):
        with patch.object(resources,"load_budget",side_effect=AssertionError("no policy needed")), \
             patch.object(resources,"WindowsNative",side_effect=AssertionError("no native")):
            for kind in ("BASIS_REPLAY","LAKE_PROJECT_CHECK","LAKE_FRESH_BASELINE",
                         "LAKE_GENERATION_RECOVERY","LEAN_FRESH_ARTIFACT","FUTURE_KIND"):
                actual=resources.preflight(self.root,kind)
                self.assertFalse(actual["allowed"]);self.assertFalse(actual["qualified"])
                self.assertEqual(actual["reason"],"RESOURCE_MONITOR_UNSUPPORTED_BUILD_KIND")

    def test_module_kind_without_exact_source_refuses_before_native_or_policy(self):
        # LAKE_MODULE is now an installed monitored kind. Missing its exact
        # source is a different refusal from an unsupported build kind.
        with patch.object(resources,"load_budget",side_effect=AssertionError("no policy needed")) as policy, \
             patch.object(resources,"WindowsNative",side_effect=AssertionError("no native")) as native:
            actual=resources.preflight(self.root,"LAKE_MODULE")
        self.assertFalse(actual["allowed"]);self.assertFalse(actual["qualified"])
        self.assertEqual(actual["reason"],"RESOURCE_OBSERVATION_UNAVAILABLE")
        policy.assert_not_called();native.assert_not_called()


class RegistryPartition(unittest.TestCase):
    def setUp(self):
        base=Path(os.environ["R11_TEST_TMP_ROOT"]).resolve();base.mkdir(parents=True,exist_ok=True)
        self.tmp=tempfile.TemporaryDirectory(prefix="registry-",dir=base);self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.contract={"asset_id":"PAID","modules":["Example"],"declarations":["Example.root","Example.consumer"],
            "asset_declarations":["Example.root"],"assurance_profile":"CURRENT_MATH_ASSET_V2",
            "accepted_scope":"Synthetic conditional fixture","dependency_asset_ids":[]}
        other={"asset_id":"UNPAID","modules":["Other"],"declarations":["Other.goal"]}
        p=self.root/inc.REGISTRY;p.parent.mkdir(parents=True)
        p.write_bytes(io.canonical({"assets":[self.contract,other]})+b"\n")
        self.ref=io.reference(self.root,inc.REGISTRY)
        self.selected=[{"asset_id":"PAID","profile":"CURRENT_MATH_ASSET_V2",
            "contract_sha256":io.digest(self.contract),"scope_sha256":io.digest(self.contract["accepted_scope"])}]
        self.evidence={"status":"ASSET_EVIDENCE_VALID_V2","acceptance_schema":lineage_schema(),
            "complete_required_ancestor_acceptance":True,
            "required_ancestor_closure":{"requested_roots":["Example.root","Example.consumer"],
                "fresh_kernel_replay":True,"whole_environment_qualified":False},
            "actual_consumer_dependencies":[{"consumer":"Example.consumer","parent":"Example.root",
                "actual_body_dependency_path":["Example.consumer","Example.root"]}]}
        self.verdict={"asset_reuse_ready":True,"blockers":[],"current_asset_evidence":self.evidence}

    def run_scope(self):
        with patch("basis_portfolio.asset_check",return_value=deepcopy(self.verdict)):
            return inc.canonical_scope(self.root,self.ref,self.selected)

    def test_full_denominator_and_unpaid_debt_are_retained(self):
        scope,debts=self.run_scope()
        self.assertEqual(debts,[])
        self.assertEqual(scope["asset_count"],2)
        self.assertEqual(scope["partition"],{"QUALIFIED":["PAID"],"EXCLUDED_WITH_REASON":[],"FORMAL_UNPAID":["UNPAID"]})
        self.assertEqual(scope["unpaid_assets"][0]["proof_roots"],[])

    def test_legacy_loaded_or_unpaid_closure_cannot_qualify(self):
        for field,value in (("acceptance_schema","MATH_ASSET_ACCEPTANCE_RECORD_V2"),
                            ("complete_required_ancestor_acceptance",False)):
            old=self.evidence[field];self.evidence[field]=value
            with self.subTest(field=field):
                scope,debts=self.run_scope();self.assertTrue(debts);self.assertFalse(scope["qualified_assets"])
            self.evidence[field]=old

    def test_missing_body_consumer_and_stale_contract_refuse(self):
        self.evidence["actual_consumer_dependencies"]=[]
        self.assertTrue(self.run_scope()[1])
        self.selected[0]["contract_sha256"]="0"*64
        self.assertTrue(self.run_scope()[1])

    def test_registry_bytes_cannot_change_after_binding(self):
        (self.root/inc.REGISTRY).write_text('{"assets":[]}',encoding="utf-8")
        with self.assertRaises(ValueError):self.run_scope()


def lineage_schema():
    return "MATH_ASSET_INCREMENTAL_ACCEPTANCE_RECORD_V1"


if __name__=="__main__":
    unittest.main()
