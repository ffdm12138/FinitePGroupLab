"""Read protected evidence without a build, a slot mutation or a new certificate."""
from contextlib import closing
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import ancestor_kernel as kernel
import archived_review_authority as archive
import archived_review_identity as identity
import asset_semantics_v2 as semantics
import scoped_l4_read_snapshot_r122 as scoped


class _Rows:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.rows[0] if self.rows else None


class ArchivedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path.cwd().resolve()
        base = cls.root / "work/session/R12-20261119/main"
        report = base / "lower_kernel_prior_semantic_negative_trials01.json"
        if not report.is_file():
            raise unittest.SkipTest("original protected review history unavailable")
        raw = report.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == "9c6d378a9148871ee76f40da2860f57a305a8784a52432f4b7b37fcfc68ddfec"
        cls.expected = json.loads(raw)["results"]
        raw = (base / "original_six_review_time_evidence01.json").read_bytes()
        assert hashlib.sha256(raw).hexdigest() == "9b50c131c475e868636aba0ee4f362cd007392cfd45f3def2c0c9ef9a3b1e4c3"
        cls.windows = json.loads(raw)
        contracts = {r["asset_id"]:r for r in json.loads(
            (cls.root / "docs/registry/base_contracts.json").read_bytes())["assets"]}
        records = semantics.read_rows_strict(cls.root, "docs/registry/base_certificates.jsonl", "asset_id")
        cls.data = {}
        for asset in cls.expected:
            contract = contracts[asset]
            a = semantics.bound_json(cls.root, records[asset]["acceptance"])
            env = semantics.bound_json(cls.root, a["environment_evidence"])
            dossier = semantics.bound_json(cls.root, a["semantic_dossier"])
            main = semantics.bound_json(cls.root, a["main_review"])
            ctx = semantics._read_ledger(cls.root, dossier, contract, a)
            cls.data[asset] = a,dossier,main,contract,env,ctx

    def connect(self):
        conn = sqlite3.connect((self.root / ".coord/state.sqlite").as_uri()+"?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        return conn

    def arguments(self, conn, asset):
        a,dossier,_,_,_,ctx = self.data[asset]
        record = dossier["identities"]["reviewer"]
        times = ctx["current_action_times"] + [dossier["review"]["completed_at"]]
        return record, a, semantics._event(conn, a["main_event_id"]), times

    def test_all_original_actions_and_unchanged_issuance(self):
        counted = 0
        for asset,(a,dossier,main,contract,env,ctx) in self.data.items():
            args = self.root,a,dossier,main,contract,env["snapshot"],ctx
            with self.subTest(asset=asset), patch.object(identity, "check", wraps=identity.check) as check:
                semantics._official_review(*args, archived_acceptance=True)
                self.assertEqual(check.call_count,1)
                times = check.call_args.args[-1]
                self.assertEqual(len(times), self.expected[asset]["reviewer_actions"])
                counted += len(times)
                check.reset_mock()
                old = self.expected[asset]["previous_official_review"]
                if old == "PASS":
                    semantics._official_review(*args)
                else:
                    with self.assertRaisesRegex(semantics.BasisError, old):
                        semantics._official_review(*args)
                check.assert_not_called()
        self.assertEqual(counted,184)

    def test_false_actors_leases_outboxes_main_events_and_action_times(self):
        errors = 0
        with closing(self.connect()) as conn:
            for asset in self.data:
                rec,a,ev,times = self.arguments(conn,asset)
                changes = [
                    (dict(rec,actor_id="non-owner"),a,ev,times,"ARCHIVED_REVIEW_ACK"),
                    (dict(rec,lease_id="absent"),a,ev,times,"ARCHIVED_REVIEW_LEASE"),
                    (dict(rec,outbox_id="absent"),a,ev,times,"ARCHIVED_REVIEW_ACK"),
                    (dict(rec,run_id="other"),a,ev,times,"ARCHIVED_REVIEW_CLAIM"),
                    (rec,dict(a,main_event_id=-1),ev,times,"ARCHIVED_REVIEW_NOT_REGISTERED"),
                    (rec,a,dict(ev,event_id=-1),times,"ARCHIVED_REVIEW_MAIN_ANCHOR"),
                    (rec,a,ev,["2020-01-01T00:00:00Z"],"ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"),
                    (rec,a,ev,[(semantics.timestamp(ev["ts"])+timedelta(seconds=1)).isoformat()],
                     "ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT")]
                merged=[]
                for low,high,*_ in sorted(self.windows[asset]["intervals"]):
                    lo,hi = semantics.timestamp(low),semantics.timestamp(high)
                    if merged and merged[-1][1] >= lo:
                        merged[-1][1] = max(merged[-1][1],hi)
                    else:
                        merged.append([lo,hi])
                for (_,lo),(hi,_) in zip(merged,merged[1:]):
                    changes.append((rec,a,ev,[(lo+(hi-lo)/2).isoformat()],"ARCHIVED_REVIEW_ACTION_OUTSIDE_LIVE_SLOT"))
                for r,v,e,t,reason in changes:
                    with self.subTest(asset=asset,reason=reason), self.assertRaisesRegex(semantics.BasisError,reason):
                        archive.check(self.root,conn,r,v,e,t)
                    errors += 1
        self.assertEqual(errors,51)

    def test_changed_lease_heartbeat_revoke_and_fence_block_history(self):
        asset=next(iter(self.data))
        with closing(self.connect()) as conn:
            record,a,event,actions=self.arguments(conn,asset)
            for field,change,reason in (
                ("state","ACTIVE","ARCHIVED_REVIEW_LEASE"),
                ("attempt_id","foreign-attempt","ARCHIVED_REVIEW_LEASE"),
                ("last_heartbeat","2020-01-01T00:00:00Z","ARCHIVED_REVIEW_LEASE_CLOCK"),
                ("invalidated_at","2020-01-01T00:00:00Z","ARCHIVED_REVIEW_LEASE_CLOCK"),
                ("fencing_generation",813,"ARCHIVED_REVIEW_FENCE_PREDECESSORS")):
                class Mutated:
                    @staticmethod
                    def execute(sql, params):
                        if sql.startswith("SELECT lease_id,run_id,worker_id,issued_at,last_heartbeat"):
                            rows=[dict(row) for row in conn.execute(sql,params)]
                            item=next(row for row in rows if row["lease_id"]==record["lease_id"])
                            item[field]=change
                            return _Rows(rows)
                        return conn.execute(sql,params)
                with self.subTest(field=field), self.assertRaisesRegex(semantics.BasisError,reason):
                    archive.check(self.root,Mutated(),record,a,event,actions)

    def test_same_task_different_actor_requires_disjoint_slot(self):
        asset=next(iter(self.data))
        with closing(self.connect()) as conn:
            r,a,event,times=self.arguments(conn,asset)
            first=min(semantics.timestamp(t) for t in times)
            ack=(first-timedelta(seconds=30)).isoformat()
            released=(first-timedelta(seconds=10)).isoformat()
            for prove_release in (False,True):
                class ExtraActor:
                    @staticmethod
                    def execute(sql,params):
                        if sql.startswith("SELECT slot_id,attempt_id,acked_at FROM spawn_outbox"):
                            return [{"slot_id":"OTHER-SLOT","attempt_id":"ATTEMPT-"+r["run_id"],"acked_at":ack}]
                        if sql.startswith("SELECT ts,payload FROM events"):
                            return [{"ts":released,"payload":'{"slot_id":"OTHER-SLOT"}'}] if prove_release else []
                        return conn.execute(sql,params)
                if prove_release:
                    archive.check(self.root,ExtraActor(),r,a,event,times)
                else:
                    with self.assertRaisesRegex(semantics.BasisError,"ARCHIVED_REVIEW_COMPETING_ACTOR"):
                        archive.check(self.root,ExtraActor(),r,a,event,times)

    def test_kernel_requires_registered_environment_and_exact_specification(self):
        a,_,_,contract,env,_=next(iter(self.data.values()))
        ref=a["environment_evidence"]
        self.assertTrue(archive.registered_environment(self.root,contract,ref))
        with patch.object(kernel,"validate_native_build") as build:
            self.assertIsNone(archive.kernel_result(self.root,contract,env["specification"],dict(ref,sha256="0"*64)))
            with self.assertRaisesRegex(ValueError,"ARCHIVED_KERNEL_SPECIFICATION"):
                archive.kernel_result(self.root,contract,dict(env["specification"],extra=True),ref)
            with self.assertRaisesRegex(semantics.BasisError,"ARCHIVED_KERNEL_REGISTERED_CONTRACT"):
                archive.registered_environment(self.root,dict(contract,extra=True),ref)
            build.assert_not_called()

    def test_authentic_renderer_and_wrong_source_combinations(self):
        hashes=set()
        for asset,(a,_,_,_,env,_) in self.data.items():
            spec=env["specification"];ev=kernel.strict_json(kernel.read_ref(self.root,spec["ancestor_kernel"],main=True))
            before,after,q=[kernel.strict_json(kernel.read_ref(self.root,ev[k],main=True)) for k in ("before","after","query")]
            refs=before["implementation"]
            self.assertEqual(kernel.render_target(archive._implementation(self.root,before,after,q),q).encode(),
                             kernel.read_ref(self.root,ev["target"]))
            hashes.add((refs[0]["sha256"],refs[2]["sha256"]))
            for variant,reason in (
                    ([refs[1],refs[0],refs[2]],"ARCHIVED_KERNEL_IMPLEMENTATION_VECTOR"),
                    ([dict(refs[0],sha256="0"*64),*refs[1:]],"ARCHIVED_KERNEL_IMPLEMENTATION_REVISION"),
                    ([dict(refs[0],sha256=archive._CURRENT_READER),refs[1],dict(refs[2],sha256=archive._OLD_TEMPLATE)],
                     "ARCHIVED_KERNEL_IMPLEMENTATION_REVISION")):
                with self.subTest(asset=asset,reason=reason), self.assertRaisesRegex(ValueError,reason):
                    archive._implementation(self.root,dict(before,implementation=variant),dict(after,implementation=variant),q)
            if refs[0]["sha256"]==archive._OLD_READER:
                with self.assertRaisesRegex(ValueError,"ARCHIVED_KERNEL_EARLY_DECLARATION_GRAMMAR"):
                    archive._implementation(self.root,before,after,dict(q,requested_roots=["Unexpected.π"]))
        self.assertEqual(len(hashes),3)



class CurrentKernelInputsTests(unittest.TestCase):
    def test_protected_parse_reuse_binds_full_query_stdout_and_returns_independent_graphs(self):
        from test_ancestor_kernel import fixture, make_replay, wire
        query, modules, rows = make_replay(*fixture())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            bid = "B-small-wire"
            output = root/".coord/build_exit"/(bid+".stdout")
            output.parent.mkdir(parents=True)
            output.write_bytes(wire(query, modules, rows).encode())
            ref = kernel.file_ref(root, output)
            native = {"row":{"build_id":bid}, "stdout":ref}
            with scoped.evaluation(root) as window:
                first = archive._current_replay_graph(root, window, native, query)
                expected = deepcopy(first)
                first["modules"].clear()
                self.assertEqual(archive._current_replay_graph(root, window, native, query), expected)
                if window.api is not None:
                    self.assertEqual(window.stats["reused_graphs"], 1)
                for changed in (dict(query,before_snapshot_sha256="f"*64),
                                dict(query,limits=dict(query["limits"],max_regions=query["limits"]["max_regions"]+1))):
                    with self.assertRaisesRegex(ValueError,"HEADER_QUERY_BINDING"):
                        archive._current_replay_graph(root, window, native, changed)
                with self.assertRaisesRegex(ValueError,"REFERENCE_CURRENT_BYTES"):
                    archive._current_replay_graph(root, window, dict(native,stdout=dict(ref,bytes=ref["bytes"]+1)), query)
                with self.assertRaisesRegex(ValueError,"ARCHIVE_BYTES_CHANGED|REFERENCE_CURRENT_BYTES"):
                    archive._current_replay_graph(root, window, dict(native,stdout=dict(ref,sha256="0"*64)), query)

    def test_registered_current_reader_requires_owned_paid_l4_and_matching_budget(self):
        from scoped_leaf_producer_r12 import paid_l4_scope
        root = Path.cwd().resolve()
        asset = "R11-P02-CRITICAL-FAMILY"
        registry = semantics.read_rows_strict(root, "docs/registry/base_certificates.jsonl", "asset_id")
        contract = next(v for v in json.loads((root/"docs/registry/base_contracts.json").read_bytes())["assets"]
                        if v["asset_id"] == asset)
        issued = semantics.bound_json(root, registry[asset]["acceptance"])
        ref = issued["environment_evidence"]
        spec = semantics.bound_json(root, ref)["specification"]
        with patch.object(kernel, "validate_result", return_value=object()) as independent:
            for scope in (scoped.evaluation(root), scoped.transaction_evaluation(root, "no-budget"),
                          scoped.transaction_evaluation(root.parent, "other-root", check_budget=lambda: None)):
                with scope:
                    self.assertIs(archive.kernel_result(root, contract, spec, ref), independent.return_value)
            self.assertEqual(independent.call_count, 3)
            budget = lambda: None
            with paid_l4_scope(root, "different-transaction", budget):
                for callback in (budget, lambda: None):
                    with scoped.transaction_evaluation(root, "a"*64, check_budget=callback):
                        # Neither a copied context nor a lookalike callback owns the native L4 slot.
                        self.assertIs(archive.kernel_result(root, contract, spec, ref), independent.return_value)
            self.assertEqual(independent.call_count, 5)

    def test_current_capture_compares_all_signed_fields_and_rechecks_at_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            def ref(path):
                return {"path":path, "bytes":1, "sha256":"1"*64}
            parsed = {"closure_sha256":"2"*64,"modules":{"One":{"artifacts":[ref("One.olean")]}}}
            signed = {"schema":kernel.SNAPSHOT_SCHEMA,"captured_at":"2026-01-01T00:00:00Z",
                      "closure_sha256":parsed["closure_sha256"],"artifacts_by_module":{"One":[ref("One.olean")]},
                      "module_sources":{"One":ref("One.lean")},"root_inputs":[ref(n) for n in kernel.ROOT_INPUTS],
                      "toolchain_artifacts":[ref("lake.exe")],"implementation":[ref(n) for n in kernel.IMPLEMENTATION_PATHS],
                      "packages":{"one":{"locked_revision":"original","observed_dirty":[]}}}
            signed["relevant_sha256"] = kernel.digest(kernel.snapshot_relevant_payload(signed))
            after = dict(signed, captured_at="2026-01-01T00:00:03Z")
            metadata = {"child_start_observed_before_utc":"2026-01-01T00:00:01Z",
                        "child_exit_observed_after_utc":"2026-01-01T00:00:02Z","subject":{"actual_command":[str(root/"lake.exe")]}}
            with scoped.transaction_evaluation(root, "bound", check_budget=lambda: None) as window:
                with patch.object(archive, "_archive_current_capture", return_value=signed):
                    actual = archive._mathematical_inputs(kernel, root, parsed, signed, after, metadata, current_implementation=True)
                    self.assertEqual(actual, signed)
                    self.assertIn(signed["relevant_sha256"], window.archive_captures)
                for key in ("artifacts_by_module", "module_sources", "root_inputs", "toolchain_artifacts",
                            "implementation", "packages", "closure_sha256"):
                    changed = deepcopy(signed)
                    if key == "packages":
                        changed[key]["one"]["locked_revision"] = "changed"
                    else:
                        changed[key] = {"changed":key}
                    with self.subTest(key=key), patch.object(archive, "_archive_current_capture", return_value=changed), \
                         self.assertRaisesRegex(ValueError, "CURRENT_RELEVANT_INPUT_CHANGED"):
                        archive._mathematical_inputs(kernel, root, parsed, signed, after, metadata, current_implementation=True)
                with patch.object(archive, "_archive_current_capture", return_value=dict(signed,relevant_sha256="3"*64)), \
                     self.assertRaisesRegex(ValueError, "ARCHIVE_CHANGED_BEFORE_COMMIT"):
                    window.verify_for_commit("bound")
                with self.assertRaisesRegex(ValueError, "ARCHIVED_KERNEL_CAPTURE_TIME"):
                    archive._mathematical_inputs(kernel, root, parsed, after, signed, metadata, current_implementation=True)
                two = dict(signed, implementation=signed["implementation"][:2])
                two["relevant_sha256"] = kernel.digest(kernel.snapshot_relevant_payload(two))
                with self.assertRaisesRegex(ValueError, "SNAPSHOT_REQUIRED_INPUTS"):
                    archive._mathematical_inputs(kernel, root, parsed, two, after, metadata, current_implementation=True)


class ReconciledSlotTests(unittest.TestCase):
    cases = {57878: "SLOT-R11-P02-REVIEW-02",57947: "SLOT-R11-P02-REVIEW-02",
             57963: "SLOT-R11-P02-REVIEW-02",57471: "SLOT-R11-ARCH2-REVIEW-01",
             57498: "SLOT-R11-ARCH2-REVIEW-01"}

    @classmethod
    def setUpClass(cls):
        cls.root=Path.cwd().resolve()
        if not (cls.root/"work/session/R11-20261117/main/journal_install02/receipt.json").is_file():
            raise unittest.SkipTest("original reconciliation observations unavailable")

    def connect(self):
        conn=sqlite3.connect((self.root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)
        conn.row_factory=sqlite3.Row
        conn.execute("BEGIN")
        return conn

    def test_actual_reviewer_survives_only_proven_filler_removals(self):
        with closing(self.connect()) as conn:
            for eid,slot in self.cases.items():
                change=conn.execute("SELECT * FROM events WHERE event_id=?",(eid,)).fetchone()
                self.assertTrue(archive._count_release_preserves_slot(self.root,conn,change,{"slot_id":slot}))
                self.assertFalse(archive._count_release_preserves_slot(self.root,conn,change,{"slot_id":"missing"}))
                bad=dict(change,payload='{"created":0,"held":3,"released":2,"reconcile":true,"want":3}')
                self.assertFalse(archive._count_release_preserves_slot(self.root,conn,bad,{"slot_id":slot}))
                with patch.object(identity,"_slot_sources",side_effect=ValueError("unapproved implementation")):
                    self.assertFalse(archive._count_release_preserves_slot(self.root,conn,change,{"slot_id":slot}))

    def test_missing_or_modified_slot_evidence(self):
        import copy
        from unittest.mock import patch
        with closing(self.connect()) as conn:
            for eid,slot in self.cases.items():
                change=conn.execute("SELECT * FROM events WHERE event_id=?",(eid,)).fetchone()
                with patch.object(identity,"_replayed_filler_release",wraps=identity._replayed_filler_release) as target:
                    self.assertTrue(archive._count_release_preserves_slot(self.root,conn,change,{"slot_id":slot}))
                    raw,records,_,_=target.call_args.args
                baseline=[dict(r)for r in raw]; records=[dict(r)for r in records]
                near=max(i for i,row in enumerate(baseline[:-1]) if json.loads(row["payload"]).get("created",0)>0)
                fixture=baseline[near];filler=next(r for r in records if r["claimed_at"]==fixture["ts"] and r["role"]=="harness_reconcile")
                def rejects(rows,slots=records):
                    self.assertFalse(archive._replayed_filler_release(rows,slots,eid,slot))
                rejects(baseline[:near]+baseline[near+1:])                       # incomplete occupancy history
                rejects(baseline,[r for r in records if r!=filler])              # missing physical filler
                rejects(baseline,records+[dict(filler,slot_id="SLOT-REC-extra")]) # unexplained same-time slot
                rejects(baseline[:-1]+[dict(baseline[-1],event_id=eid-1)])       # different event in one second
                payload=json.loads(baseline[-1]["payload"]);payload["released"]+=1
                rejects(baseline[:-1]+[dict(baseline[-1],payload=json.dumps(payload))])
                rows=copy.deepcopy(baseline)
                for row in rows:
                    row["event_id"]*=2
                # The filler was specifically released between its creation and the later summary;
                # the recorded final count then cannot establish the requested preservation.
                explicit=dict(rows[near],event_type="SLOT_RELEASE",payload=json.dumps({"slot_id":filler["slot_id"],"holder":""}),
                              event_id=rows[near]["event_id"]+1)
                rows.insert(near+1,explicit)
                self.assertFalse(archive._replayed_filler_release(rows,records,2*eid,slot))
                self.assertFalse(archive._replayed_filler_release(baseline,records,eid,filler["slot_id"]))

    def test_earliest_two_member_renderer_and_rejected_impostors(self):
        from copy import deepcopy
        src=self.root/"work/session/R11-20261117/main/ancestor_inputs/evidence01.json"
        evidence=json.loads(src.read_bytes())
        before=kernel.strict_json(kernel.read_ref(self.root,evidence["before"],main=True))
        after=kernel.strict_json(kernel.read_ref(self.root,evidence["after"],main=True))
        query=kernel.query_checked(kernel.strict_json(kernel.read_ref(self.root,evidence["query"],main=True)))
        target=kernel.read_ref(self.root,evidence["target"])
        text=archive._implementation(self.root,before,after,query)
        self.assertEqual(kernel.render_target(text,query).encode("utf8"),target)
        for kind in ("newest_reader","posthoc_compact","different_after","wrong_template","nonplain_query"):
            with self.subTest(kind=kind):
                b,a,q=deepcopy(before),deepcopy(after),deepcopy(query)
                if kind=="newest_reader":b["implementation"][0]["sha256"]=archive._CURRENT_READER
                elif kind=="posthoc_compact":b["implementation"].append(dict(b["implementation"][1],path=kernel.IMPLEMENTATION_PATHS[2]))
                elif kind=="different_after":a["implementation"][0]["sha256"]="f"*64
                elif kind=="wrong_template":b["implementation"][1]["sha256"]=archive._CURRENT_TEMPLATE
                else:q["schema"]=kernel.QUERY_SCHEMA_V3
                if kind!="different_after":a["implementation"]=deepcopy(b["implementation"])
                with self.assertRaises(ValueError):archive._implementation(self.root,b,a,q)
        observed={"closure_sha256":before["closure_sha256"],"modules":list(before["module_sources"])}
        archive._plain_snapshot_checked(kernel,before,observed)
        for bad in ("digest","module","source","root","tool","artifact"):
            with self.subTest(field=bad):
                b=deepcopy(before)
                if bad=="digest":b["relevant_sha256"]="0"*64
                elif bad=="module":b["artifacts_by_module"].pop(next(iter(b["artifacts_by_module"])))
                elif bad=="source":b["module_sources"].pop(next(iter(b["module_sources"])))
                elif bad=="root":b["root_inputs"]=b["root_inputs"][1:]
                elif bad=="tool":b["toolchain_artifacts"][0]["bytes"]=-1
                else:b["artifacts_by_module"][next(iter(b["artifacts_by_module"]))]=[]
                if bad!="digest":b["relevant_sha256"]=kernel.digest(kernel.snapshot_relevant_payload(b))
                with self.assertRaises(ValueError):archive._plain_snapshot_checked(kernel,b,observed)

    def test_archived_reviewer_and_main_bindings_on_both_actual_dossiers(self):
        assets=("R7-KERNEL-PROJECTION-RANK","R11-P02-UPPER-INNER-COCYCLE")
        registry=semantics.read_rows_strict(self.root,"docs/registry/base_certificates.jsonl","asset_id")
        contracts={c["asset_id"]:c for c in json.loads((self.root/"docs/registry/base_contracts.json").read_bytes())["assets"]}
        for a,count in zip(assets,(10,35)):
            acc=semantics.bound_json(self.root,registry[a]["acceptance"])
            main=semantics.bound_json(self.root,acc["main_review"])
            dossier=semantics.bound_json(self.root,acc["semantic_dossier"])
            snapshot=semantics.bound_json(self.root,acc["environment_evidence"])["snapshot"]
            ctx=semantics._read_ledger(self.root,dossier,contracts[a],acc)
            self.assertEqual(len(ctx["current_action_times"])+1,count)
            semantics._official_review(self.root,acc,dossier,main,contracts[a],snapshot,ctx,archived_acceptance=True)

if __name__ == "__main__":
    unittest.main()
