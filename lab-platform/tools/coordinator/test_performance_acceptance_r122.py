"""Exercise the real issuer in an isolated project with actual archived inputs.

Only the missing future measurements and terminal commit are modeled in the
temporary project. They never enter the author's working tree or production DB.
"""
from contextlib import closing
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from test_support import short_fixture_parent

import performance_acceptance_r122 as installed
import performance_native_records as records
import performance_measurement_evidence as measurements


HISTORICAL_FIXTURE = {
    "path": "work/session/R14-20261128/req066-p2-full-regression-repair-v1/historical-fixture-capture02/fixture.json",
    "bytes": 18672,
    "sha256": "e4bf9b96db732e541c30443b4b354d0ec6c36369cf05e0cbeee001dc64ad80aa",
}


def historical_fixture():
    """Use Main's exact bounded historical rows; never connect to production."""
    live = Path(installed.__file__).resolve().parents[2]

    def read(ref):
        path = live / ref["path"]
        if not path.resolve().is_relative_to(live) or path.stat().st_size != ref["bytes"]:
            raise ValueError("HISTORICAL_FIXTURE_BINDING")
        raw = path.read_bytes()
        if len(raw) >= 1 << 20 or hashlib.sha256(raw).hexdigest() != ref["sha256"]:
            raise ValueError("HISTORICAL_FIXTURE_BINDING")
        return raw

    manifest = json.loads(read(HISTORICAL_FIXTURE))
    if manifest["schema"] != "MAIN_EXACT_HISTORICAL_TEST_DATABASE_V1":
        raise ValueError("HISTORICAL_FIXTURE_SCHEMA")
    queries = json.loads(read(manifest["queries"]))
    files = json.loads(read(manifest["files"]))
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.row_factory = sqlite3.Row
    try:
        connection.deserialize(read(manifest["database"]))
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        cap = ((1 << 20) - 1) // page_size
        if connection.execute("PRAGMA max_page_count=" + str(cap)).fetchone()[0] > cap:
            raise ValueError("HISTORICAL_FIXTURE_DATABASE_LIMIT")
        size = page_size * connection.execute("PRAGMA page_count").fetchone()[0]
        if size != manifest["memory_database_bytes"] or size >= 1 << 20:
            raise ValueError("HISTORICAL_FIXTURE_DATABASE_LIMIT")
        for query in queries:
            sql, args = json.loads(query["key"])
            rows = [dict(row) for row in connection.execute(sql, args)]
            if records.digest(records.canonical(rows)) != query["sha256"]:
                raise ValueError("HISTORICAL_FIXTURE_QUERY_CHANGED")
        connection.execute("PRAGMA query_only=ON")
        inputs = HistoricalInputs(live, connection, {row["key"] for row in queries})
        return manifest, files, inputs
    except BaseException:
        connection.close()
        raise


class HistoricalInputs(installed.Inputs):
    def __init__(self, root, connection, captured):
        super().__init__(root, connection)
        self.captured = captured

    def query(self, sql, args):
        key = records.canonical([sql, args]).decode()
        if key not in self.captured:
            raise ValueError("HISTORICAL_FIXTURE_QUERY_NOT_CAPTURED")
        return super().query(sql, args)


class IsolatedProject:
    def __init__(self, root, cleanup=None):
        if cleanup:
            cleanup(self.close)
        self.root = root
        self.live = Path(installed.__file__).resolve().parents[2]
        (root / ".coord").mkdir()
        self.db = sqlite3.connect(root / ".coord/state.sqlite", isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA page_size=1024")
        assert self.db.execute("PRAGMA max_page_count=1023").fetchone()[0] == 1023
        self.snapshot, self.fixture_files, self.src = historical_fixture()
        self.original = self.src.conn
        for name in ("meta","events","builds","worker_leases"):
            schema = self.original.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()[0]
            self.db.execute(schema)
        self.db.execute("CREATE INDEX idx_events_build ON events(build_id)")
        for path in installed.VERSIONS:
            self.copy(path)
        self.copy(records.REGISTRY)
        self.copy(records.FROZEN_CONTRACTS)
        for line in (self.live/records.REGISTRY).read_bytes().splitlines():
            if line.strip() and not line.startswith(b"#"):
                self.copy(json.loads(line)["acceptance"]["path"])
        self.copy(records.BROKER)
        self.copy(records.BROKER.rsplit("/",1)[0] + "/verification.json")
        self.copy(records.MAIN + "measured_l4_command01.py")
        self.copy(records.MAIN + "measured_l4_command02.py")
        self.copy(records.MAIN + "measured_l4_command03.py")
        self.copy(records.MAIN + "measured_l4_command04.py")
        self.copy(records.MAIN + "measured_l4_command05.py")
        self.load_private_issuer()
        self.src.files = {path:self.fixture_files[path] for path in self.snapshot["initial_files"]}
        self.src.rows = dict(self.snapshot["initial_queries"])
        self.pairs = self.snapshot["pairs"]
        for path in self.src.files:
            self.copy(path)
        self.copy_rows()
        self.cross = self.cross_grants()
        self.l4 = self.l4_measurement()
        self.guard = self.regression_observation()
        self.request = {"schema":installed.SCHEMA,"versions":[self.reference(p) for p in installed.VERSIONS],
                        "cross_grants":self.cross,"l4":self.l4,"guards":self.guard}
        self.payload = self.authorize()

    def load_private_issuer(self):
        import sys
        from unittest.mock import patch
        # Load the real private owners together, then restore the shared import registry.
        with patch.dict(sys.modules):
            for name in ("performance_native_records", "performance_measurement_evidence",
                         "performance_acceptance_r122"):
                spec = importlib.util.spec_from_file_location(name, self.root/"tools/coordinator"/(name+".py"))
                module = importlib.util.module_from_spec(spec)
                sys.modules[name] = module
                spec.loader.exec_module(module)
            self.issuer = module


    def close(self):
        for attr in ("db","original"):
            connection=getattr(self,attr,None)
            if connection is not None:
                connection.close()

    def copy(self, rel):
        target = self.root/rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if rel in (records.CONTRACTS, records.FROZEN_CONTRACTS):
            expected = self.fixture_files[rel]
            total, digest = 0, hashlib.sha256()
            with (self.live/rel).open("rb") as source, target.open("wb") as output:
                while True:
                    block = source.read(min(1 << 20, expected["bytes"] + 1 - total))
                    if not block:
                        break
                    total += len(block)
                    if total > expected["bytes"]:
                        raise ValueError("HISTORICAL_CONTRACT_COPY_SIZE")
                    digest.update(block)
                    output.write(block)
            if total != expected["bytes"] or digest.hexdigest() != expected["sha256"]:
                raise ValueError("HISTORICAL_CONTRACT_COPY_BINDING")
        else:
            shutil.copyfile(self.live/rel,target)

    def copy_rows(self):
        for key in self.src.rows:
            sql, args = json.loads(key)
            table = sql.split(" FROM ")[1].split()[0]
            for reduced in self.original.execute(sql,args):
                row = dict(reduced)
                if table == "worker_leases":
                    row = dict(self.original.execute("SELECT * FROM worker_leases WHERE lease_id=?",(row["lease_id"],)).fetchone())
                marks = ",".join("?" for _ in row)
                self.db.execute("INSERT OR IGNORE INTO "+table+"("+",".join(row)+") VALUES("+marks+")",tuple(row.values()))

    def event(self, eid):
        row, = self.src.query("SELECT * FROM events WHERE event_id=?", (eid,))
        self.src.event(eid, row["event_type"])
        self.copy_rows()

    def raw(self, path, raw):
        full = self.root/path
        full.parent.mkdir(parents=True,exist_ok=True)
        full.write_bytes(raw)
        return self.reference(path)

    def obj(self, path, obj):
        return self.raw(path, json.dumps(obj,ensure_ascii=False,indent=2).encode())

    def read(self, path):
        return json.loads((self.root/path).read_bytes())

    def reference(self, path):
        raw = (self.root/path).read_bytes()
        return {"path":path,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

    def commit(self, kind, ref):
        cur = self.db.execute("INSERT INTO events(ts,event_type,agent,payload) VALUES(?,'PROGRESS','main',?)",
           ("2026-11-30T00:00:00Z", json.dumps({"kind":kind,"evidence":ref})))
        return {"event_id":cur.lastrowid,"evidence":ref}

    def authorize(self):
        ref = self.obj(installed.REQUEST,self.request)
        row = self.commit("R122_PERFORMANCE_ISSUE_AUTHORIZED",ref)
        return {"authorization_event":row["event_id"], "request":ref}

    def residual_fixture(self,provider):
        # Model a future healthy metadata observer only inside this temporary
        # project. The frozen negative and its original SQL bindings stay intact.
        paid,_,_=measurements.paid_residual_bindings(self.src)
        for path in self.src.files:
            if not (self.root/path).is_file():
                self.copy(path)
        self.copy_rows()
        frozen=records.RESIDUAL02
        folder=records.PROVIDER_ROOT+"finalprofile03/"
        old="provenance_residual02"
        new="provenance_residual03"
        def corrected(obj):
            if isinstance(obj,str):
                return obj.replace(frozen+old,folder+new).replace(frozen,folder)
            if isinstance(obj,dict):
                return {k:corrected(v) for k,v in obj.items()}
            if isinstance(obj,list):
                return [corrected(v) for v in obj]
            return obj
        def original(suffix):
            return corrected(json.loads((self.live/(frozen+old+suffix)).read_bytes()))
        def write(suffix,value):
            return self.obj(folder+new+suffix,value)
        for name in ("residual_final.py","finite_residual.py","native_counters.py","authority02.py"):
            self.raw(folder+name,(self.live/(frozen+name)).read_bytes())
        self.obj(folder+"production_sources.json",{n:v["sha256"] for n,v in provider.items()})
        for suffix in (".native.stdout",".native.stderr",".pstats"):
            self.raw(folder+new+suffix,(self.live/(frozen+old+suffix)).read_bytes())
        start=write(".start.json",original(".start.json"))
        write(".intent.json",original(".intent.json"))
        write(".dispatch.json",original(".dispatch.json"))
        original_wait=write(".original_wait.json",dict(original(".original_wait.json"),original_start=start))
        obs=original(".json")
        obs.update(source_before=provider,source_after=provider)
        for r in obs["successful_original_file_reads"]:
            if (r["path"],r["bytes"],r["sha256"]) in paid:
                obs["attribution"]["theorem_tree_leaf.file_bytes "+r["path"]][1][2]-=r["repeated_reads"]
                obs["attribution"]["theorem_tree_leaf.file_bytes "+r["path"]][1][3]-=r["repeated_read_bytes"]
                r.update(repeated_reads=0,repeated_read_bytes=0)
        result=write(".json",obs)
        return write(".wait.json",dict(original(".wait.json"),original_wait=original_wait,result=result))

    def cross_grants(self):
        from fresh_artifact import canonical_hash
        prefix = records.CROSS.rsplit("/",1)[0]+"/"
        reference = json.loads((self.live/(prefix+"pair_small02.json")).read_bytes())
        template_wait = json.loads((self.live/(prefix+"pair_small02.wait.json")).read_bytes())
        template_start = json.loads((self.live/(prefix+"pair_small02.start.json")).read_bytes())
        template_orig = json.loads((self.live/(prefix+"pair_small02.original_wait.json")).read_bytes())
        intent = json.loads((self.live/(prefix+"pair_small02.intent.json")).read_bytes())
        for name in records.OBSERVERS03:
            self.copy(records.MEASURE03+name)
        provider = {name+".py":self.reference("tools/coordinator/"+name+".py") for name in (*records.SOURCES03,Path(records.PARENT_INPUTS).stem,Path(records.ORDINARY_INPUTS).stem)}
        manifest = self.obj(records.MEASURE03+"production_sources.json",{k:v["sha256"] for k,v in provider.items()})
        def emit_case(role, measurement, entry):
            base = records.MEASURE03+role
            case = records.CASES03[role]
            launch = dict(template_start,worker=self.reference(records.MEASURE03+"bench_provenance.py"),
                          supervisor=1200+case,pid=1400+case,supervisor_creation=template_start["supervisor_creation"]+case*100,
                          creation_filetime=template_start["creation_filetime"]+case*100,utc_ns=template_start["utc_ns"]+case*10000)
            start = self.obj(base+".start.json",launch)
            self.obj(base+".dispatch.json",{"pid":launch["supervisor"],"creation_filetime":launch["supervisor_creation"]})
            supervisor = self.reference(records.MEASURE03+"finite_provenance.py")
            self.obj(base+".intent.json",dict(intent,worker=launch["worker"],supervisor=supervisor,case=case,deadline_s=850))
            result = dict(measurement,provider_sources=provider,provider_sources_after=provider,observer=launch["worker"],
                          supervisor=supervisor,authority_gate=self.reference(records.MEASURE03+"authority02.py"),
                          source_manifest=manifest,production_sql={"indexes":[dict(r) for r in self.db.execute("PRAGMA index_list(events)")],
                          "pass_query_plan":[dict(r) for r in self.db.execute("EXPLAIN QUERY PLAN SELECT * FROM events WHERE build_id=? AND event_type='BUILD_PASS'",(entry,))]})
            shifted_bytes = 0
            for i,ph in enumerate(result["phases"]):
                ph["before"]["io"][3] += shifted_bytes
                ph["after"]["io"][3] += shifted_bytes
                if ph["phase"]=="independent_cold_baseline":
                    difference=max(0,ph["counts"]["artifact_hashed_bytes"]-ph["io"][3])
                    ph["io"][3] += difference
                    ph["after"]["io"][3] += difference
                    shifted_bytes += difference
                phase_path = base+"."+str(i)+"_"+ph["phase"]
                self.obj(phase_path+".complete.json",ph)
                self.obj(phase_path+".acquired.json",dict(mode="PAID_SCAN",bid=ph["bid"],phase=ph["phase"],
                    pid=launch["pid"],creation_filetime=launch["creation_filetime"]))
            identity = {k:launch[k] for k in ("pid","creation_filetime","supervisor","supervisor_creation")}
            orig = self.obj(base+".original_wait.json",dict(template_orig,original_start=start,**identity))
            wait = dict(copy.deepcopy(template_wait),result=self.obj(base+".json",result),original_wait=orig,**identity)
            wait["job_member_samples"] = [[launch["supervisor"]]]
            wait["native"]["creation_filetime"] = launch["creation_filetime"]
            wait["native"]["io"][3] += shifted_bytes
            wait["stdout"] = self.raw(base+".native.stdout",b"")
            wait["stderr"] = self.raw(base+".native.stderr",b"")
            return self.obj(base+".wait.json",wait)
        scenarios = ((61647,61705,61651),(None,61756,None),(59769,61764,61743))
        param = ("B-20261121T083236Z-b52b8d3d","B-20261121T085914Z-0d19377c")
        lookup = lambda key:self.original.execute("SELECT event_id FROM events WHERE build_id=? AND event_type='BUILD_PASS'",(key,)).fetchone()[0]
        scenarios = (scenarios[0],(lookup(param[0]),61756,lookup(param[1])),scenarios[2])
        waits = []
        for idx, ids in enumerate(scenarios):
            def entry(eid):
                er, payload = self.src.event(eid,"BUILD_PASS")
                key = er["build_id"]
                row = dict(self.original.execute("SELECT * FROM builds WHERE build_id=?",(key,)).fetchone())
                grant = dict(self.original.execute("SELECT * FROM events WHERE build_id=? AND event_type='BUILD_GRANTED'",(key,)).fetchone())
                rec = {"id":key,"kind":row["build_kind"],"target":row["validated_target"],"task":row["task_id"],
                       "run":row["run_id"],"grant":grant["event_id"],"pass":eid,"content_key":row["content_key"],
                       "event_hashes":{"BUILD_GRANTED":canonical_hash(grant),"BUILD_PASS":canonical_hash(er)},
                       "original_native_wait":payload["ordinary_lean_original_wait"],"resource":payload["resource_observation"],
                       "resource_lock":json.loads(grant["payload"])["resource_lock_receipt"]}
                rec["actual_native_wait_content"] = self.src.bound(rec["original_native_wait"])
                if row["build_kind"] == "LEAN_FRESH_ARTIFACT":
                    obs = payload["ordinary_module_artifact_observation"]
                    rec.update(before=obs["before"],output=obs["binding"],publication=payload["scoped_native_publication"])
                records.original_entry(self.src,rec)
                self.copy(rec["target"])
                return rec
            originals = [entry(e) for e in ids]
            for path in self.src.files:
                if not (self.root/path).exists():
                    self.copy(path)
            self.copy_rows()
            first,second = [self.read(r["before"]["path"]) for r in originals[:2]]
            def members(old):
                setup = self.read(old["setup_snapshot"]["path"])
                return {str(Path(x)) for groups in setup["importArts"].values() for group in groups for x in group}
            a,b = members(first),members(second)
            out = copy.deepcopy(reference)
            out["originals"] = originals
            out["signed_setup_difference"] = {"added":sorted(b-a),"removed":sorted(a-b),"unchanged":len(a&b)}
            for i,phase in enumerate(out["phases"]):
                current = first if i < 3 else second
                who = originals[0 if i<3 else 1]
                phase.update(bid=who["id"],canonical=current["artifact_map"],setup=current["setup_snapshot"],input_schema=current["inputs"]["schema"])
                if i == 2:
                    callback = measurements.needs_callback(first)
                    phase["counts"].update(recorded_wait=originals[0]["original_native_wait"],artifact_opens=0,
                        held_row_hits=first["artifact_map"]["files"] if callback else 0,replayed_callback=callback)
                else:
                    record = phase["counts"]
                    opens = current["artifact_map"]["files"] if i in (0,5) else len(b-a) if i==3 else 0
                    record.update(complete_map=current["artifact_map"],artifact_opens=opens,physical_new_path_count=opens,
                                  retained_inputs=current["artifact_map"]["files"],namespace_rebound_file_handles=0)
                    if i in (0,5):
                        record.update(artifact_hashed_bytes=current["artifact_map"]["bytes"],held_row_hits=0,whole_map_hits=0)
                    if i == 3:
                        changed = sorted(Path(x).relative_to(self.live).as_posix() for x in b-a)
                        record["physical_new_paths"] = changed if len(changed)<=128 else None
                        record["changed_path_differential"] = {"expected":len(changed),"actual":len(changed),
                            "unchanged_opened":0,"missing":0,"expected_set_sha256":canonical_hash(changed),
                            "actual_set_sha256":canonical_hash(changed)}
                    if i == 4:
                        callback = measurements.needs_callback(second)
                        record.update(whole_map_hits=0 if callback else 1,held_row_hits=current["artifact_map"]["files"] if callback else 0)
            role=("pair_small03","pair_large03","pair_mid03")[idx]
            if role=="pair_large03":
                comparison=out["phases"].pop()
                out["after_all_close"]["wall_ns"]=out["phases"][-1]["after"]["wall_ns"]
                cold_doc=dict(out,phases=[comparison])
                independent=emit_case("pair_large_cold03",cold_doc,originals[0]["id"])
            waits.append(emit_case(role,out,originals[0]["id"]))
        for name in records.APPEND_OBSERVERS03:
            self.copy(records.APPEND03+name)
        base = records.APPEND03+"append_fixture03"
        worker = self.reference(records.APPEND03+"append_fixture03.py")
        supervisor = self.reference(records.APPEND03+"finite_append03.py")
        launch = dict(template_start,worker=worker)
        start = self.obj(base+".start.json",launch)
        self.obj(base+".dispatch.json",{"pid":launch["supervisor"],"creation_filetime":launch["supervisor_creation"]})
        original = self.obj(base+".original_wait.json",dict(template_orig,original_start=start))
        self.obj(base+".intent.json",dict(worker=worker,supervisor=supervisor,case=4,deadline_s=680))
        dst = {"path":".lake/build/lib/lean/New.olean","sha256":"9"*64,"bytes":45}
        staged = dict(dst,path=".coord/stage/New.olean")
        raw = dict(build_id="first",stage=staged,destination=dst,schema="ISOLATED_NORMAL_HARDLINK_FIXTURE")
        import os
        encoded = json.dumps(raw,indent=2).replace("\n",os.linesep).encode()
        pub = {"path":".coord/stage/publication.json","bytes":len(encoded),"sha256":hashlib.sha256(encoded).hexdigest()}
        changed = {"held_row_hits":1026,"artifact_opens":1,"proved_expected_appends":1,"namespace_rebound_file_handles":0,
                   "old_directory_rebind_visits":0,"core_directory_scans":0,"root_anchor_checks":21,"journal_epoch":10,
                   "initial_epoch":10,"ending_usn":60}
        fixture = {"fixture":True,"expected_old_unchanged":1026,"closed":True,"before_absent":True,"linked_same_file":True,
             "destination":dst["path"],"stage":staged["path"],"raw_publication":raw,"fixture_publication_ref":pub,
             "fixture_commit_event":{"scoped_native_publication":pub},"old_epoch":10,"old_floor":20,"old_end":50,"rc":0,
             "provider_sources":provider,"provider_sources_after":provider,"source_manifest":
                 self.obj(records.APPEND03+"production_sources.json",{k:v["sha256"] for k,v in provider.items()}),
             "observer":worker,"supervisor":supervisor,"exact_live_resource_policy":self.reference("config/coordinator.toml"),
             "metrics":[{"phase":"first_prepare","counts":{"artifact_opens":1026}},{"phase":"next_prepare","counts":changed},
                        {"phase":"next_finish","counts":{"artifact_opens":0,"namespace_rebound_file_handles":0,"core_directory_scans":0}}]}
        result = self.obj(base+".json",fixture)
        summary_wait = dict(template_wait,original_wait=original,result=result)
        summary_wait["stdout"] = self.raw(base+".native.stdout",b"")
        summary_wait["stderr"] = self.raw(base+".native.stderr",b"")
        wait = self.obj(base+".wait.json",summary_wait)
        report = self.obj(records.MAIN+"isolated_publication.json",dict(schema="R122_NORMAL_PUBLICATION_NAMESPACE_V1",wait=wait))
        namespace = self.commit("R122_CHECKED_PUBLICATION_NAMESPACE",report)
        summary = self.obj(records.MAIN+"cross_grant_observations01.json",
                           dict(schema="R122_CROSS_GRANT_ORIGINAL_OBSERVATIONS_V1",waits=waits,independent_cold=independent,namespace_publication=namespace,
                                residual_wait=self.residual_fixture(provider)))
        return self.commit("R122_MEASURED_CROSS_GRANT_INPUTS",summary)

    def l4_measurement(self):
        prefix = records.MAIN + "isolated_equivalent/"
        txid = records.TX + "02"
        path = "work/transactions/"+txid+".json"
        frozen = records.MAIN + "prime_shear_l4_02_original_validated.json"
        self.copy(frozen)
        tx = self.read(frozen)
        certificate = tx["operations"][0]["record"]
        for section in tx["preconditions"]:
            name = section.split(":",1)[1].rsplit("=",1)[0]
            self.copy(name)
        signed = self.read(certificate["acceptance"]["path"])
        reviewed = self.read(signed["semantic_dossier"]["path"])
        self.event(signed["main_event_id"])
        self.event(reviewed["identities"]["reviewer"]["claim_event_id"])
        for name in signed["source_bindings"]:
            self.copy(name)
        backup = self.read("work/transactions/"+records.TX+"01.json")["backup_manifest"][0]
        current = (self.live/backup["backup"]).read_bytes()
        assert hashlib.sha256(current).hexdigest() == backup["sha256"]
        after = current + ((b"" if current.endswith(b"\n") else b"\n")+json.dumps(certificate).encode()+b"\n")
        self.raw(records.REGISTRY, after)
        tx.update(state="COMMITTED",record_sha256="e"*64,files_changed=[records.REGISTRY],
             operations_applied=["ACCEPT_BASE_ASSET"],projection_journal_completed=True,
             projection_journal_result={"outcome":"COMMITTED","status":"EXACT_WRITES_RECONCILED","paths":[records.REGISTRY]},
             ledger_hash_before={records.REGISTRY:hashlib.sha256(current).hexdigest()},
             ledger_hash_after={records.REGISTRY:hashlib.sha256(after).hexdigest()})
        from transactions import _applying_record_hash, _commit_decision_key
        tx.update(commit_decision_schema="SQLITE_COMMIT_RECEIPT_V1",receipt="work/receipts/"+txid+".receipt.json")
        applied = {k:v for k,v in tx.items() if k not in ("applied_at","ledger_hash_before","ledger_hash_after",
               "receipt","projection_journal_result","projection_journal_completed")}
        applied.update(state="APPLYING",operations_applied=[],files_changed=[])
        tx["record_sha256"] = _applying_record_hash(applied)
        terminal = self.obj(path,tx)
        receipt = self.obj("work/receipts/"+txid+".receipt.json",{k:tx[k] for k in ("state",
                 "record_sha256","files_changed","operations_applied","transaction_id","task_id","ledger_hash_before","ledger_hash_after")})
        self.db.execute("INSERT INTO meta(key,value) VALUES(?,?)",(_commit_decision_key(txid),json.dumps(self.read(receipt["path"]))))
        for name in ("original_l4_validate02_function_and_os24.json","original_l4_same_snapshot_measured_scope24.json"):
            evidence = "work/session/R12-20261119/main/performance_current_readonly24/"+name
            self.copy(evidence)
        self.copy(self.read(evidence)["actual_phase"]["path"])
        inputs = [self.reference(path) for path in records.L4_SOURCES]
        self.obj(prefix+"intent.json",{"command":["transaction","--actor","main","apply","--transaction-id",txid],
                 "reserve":records.RESERVE, "mode":"apply","max_seconds":1200,"max_job_read_bytes":48*1024**3,"inputs":inputs,
                 "transaction_before":dict(self.reference(frozen),path=path)})
        identity = {"pid":3011,"creation_filetime":134399000000000011}
        self.obj(prefix+"launch.json",{"identity":identity})
        wait = self.obj(prefix+"original_wait.json",{"basis":"ORIGINAL_POPEN_WAIT","rc":0,"reason":None,"identity":identity})
        self.obj(prefix+"samples.jsonl",{"available":5*1024**3,"read_bytes":100,"reads":20})
        # JSONL traces are one object per line.
        self.raw(prefix+"samples.jsonl",b'{"available":5368709120,"read_bytes":100,"reads":20}\n')
        log = self.raw(prefix+"output.log",("TRANSACTION="+txid+" STATE=COMMITTED\n").encode())
        report = self.obj(prefix+"measurement.json",dict(native_exit=0,stop_reason=None,identity=identity,
            min_physical_available=5*1024**3,original_wait=wait,stdout=log,elapsed_s=5,quiescent=True,measured_sources_stable=True,
            final_job={"active":0,"total_processes":1,"reads":30,"read_bytes":200,"user_s":1,"kernel_s":1,"peak_job_private":1024},
            transaction_after=terminal,certificate_receipt=receipt))
        return self.commit("R122_MEASURED_ORIGINAL_L4", report)

    def regression_observation(self):
        import ast
        lines, versions = [], []
        for mod, words in records.GUARDS.items():
            path = "tools/coordinator/"+mod+".py"
            self.copy(path)
            versions.append(self.reference(path))
            tests = [n.name for n in ast.walk(ast.parse((self.root/path).read_text(encoding="utf-8-sig")))
                     if isinstance(n,ast.FunctionDef) and n.name.startswith("test_")]
            for name in tests:
                lines.append(name+" ("+mod+".Suite."+name+") ... ok")
        lines.extend(["",f"Ran {len(lines)} tests in 5.0s","","OK",""])
        folder = records.MAIN+"isolated_regressions/"
        log = self.raw(folder+"stderr.txt","\n".join(lines).encode())
        vector = {Path(r["path"]).stem:r["sha256"] for r in versions}
        for name in ("builds","transactions","lean_resource_lock","build_resources","performance_resource_scheduling_r122"):
            vector[name] = self.reference("tools/coordinator/"+name+".py")["sha256"]
        stdout = self.raw(folder+"stdout.txt",b"")
        start = dict(pid=31,supervisor_pid=32,creation_filetime_100ns=14001,argv=["unittest","-v",*records.GUARDS],
                     stage=str(self.root/"tools/coordinator"),sha256=vector)
        self.obj(folder+"start.json",start)
        wait = self.obj(folder+"original_wait.json",dict(start,basis="ORIGINAL_POPEN_WAIT",native_filetimes=[14001,14010,7,3],
            sources_unchanged=True,post_sha256=vector,exit_code=0,stderr=log["sha256"],stdout=stdout["sha256"],
            modules=list(records.GUARDS)))
        return self.commit("R122_INSTALLED_REGRESSIONS", self.obj(records.MAIN+"regression_observations01.json",
            dict(runs=[dict(wait=wait,stderr=log,versions=versions)],broker=self.reference(records.BROKER),
                 broker_verification=self.reference(records.BROKER.rsplit("/",1)[0]+"/verification.json"),
                 historical_resource_failure=58438)))


class NumberedGuardReports(unittest.TestCase):
    def test_canonical_numbers_reuse_exact_bytes_before_filling_a_gap(self):
        stem = records.MAIN + "regression_observations"
        for number in (1, 2, 10, 99, 100):
            self.assertEqual(records.guard_report_number(stem + f"{number:02d}.json"), number)
        for path in (stem+"00.json", stem+"1.json", stem+"002.json", stem+"0\u0661.json", stem+"-02.json",
                     stem+"02.json.bak", stem+"02.JSON", records.MAIN+"extra/../regression_observations02.json",
                     "work/session/R12-20261119/regression_observations02.json"):
            with self.subTest(path=path), self.assertRaisesRegex(installed.Refused, "MAIN_REGRESSION_SCOPE"):
                records.guards(None, {"evidence":{"path":path}})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/records.MAIN).mkdir(parents=True)
            old, existing, fresh = b'{"x":1}\n', b'{"x":3}\n', b'{"x":2}\n'
            (root/(stem+"01.json")).write_bytes(old)
            (root/(stem+"03.json")).write_bytes(existing)
            (root/(stem+"04.json")).write_bytes(existing)
            (root/(stem+"005.json")).write_bytes(fresh)
            self.assertEqual(records.select_guard_report(root, old), stem+"01.json")
            self.assertEqual(records.select_guard_report(root, existing), stem+"03.json")
            self.assertEqual(records.select_guard_report(root, fresh), stem+"02.json")
            self.assertEqual(records.select_guard_report(root, old.rstrip()), stem+"02.json")
            self.assertFalse((root/(stem+"02.json")).exists())

        # Source identity only: this fixture returns PRAGMA names and never opens a database.
        from types import SimpleNamespace
        from unittest.mock import patch
        live = Path(installed.__file__).resolve().parents[2]
        calls = []

        def database_names(sql):
            self.assertEqual(sql, "PRAGMA database_list")
            calls.append(sql)
            return [(0, "main", str(live / ".coord/state.sqlite"))]

        connection = SimpleNamespace(execute=database_names)
        self.assertIs(installed.Inputs, records.Inputs)
        self.assertIs(installed.Refused, records.Refused)
        self.assertIs(installed._records, records)
        self.assertIs(installed._measurements, measurements)
        self.assertIsNone(installed.context(live, connection))
        for owner in (records, measurements):
            with self.subTest(owner=owner.__name__), patch.object(
                    owner, "__spec__", SimpleNamespace(origin=str(live / "foreign.py"))):
                with self.assertRaisesRegex(installed.Refused, "INSTALLED_PERFORMANCE_OWNER_REQUIRED"):
                    installed.context(live, connection)
            with self.subTest(owner=owner.__name__), patch.object(owner, "__file__", str(live / "foreign.py")):
                with self.assertRaisesRegex(installed.Refused, "INSTALLED_PERFORMANCE_OWNER_REQUIRED"):
                    installed.context(live, connection)
        with patch.object(installed, "Inputs", object()):
            with self.assertRaisesRegex(installed.Refused, "PERFORMANCE_INPUT_OWNER_SPLIT"):
                installed.context(live, connection)
        self.assertEqual(len(calls), 6)

    def test_numbered_report_needs_matching_main_event_and_complete_waits(self):
        with tempfile.TemporaryDirectory() as tmp, closing(sqlite3.connect(":memory:")) as db:
            root = Path(tmp)
            (root/records.MAIN).mkdir(parents=True)
            path = records.MAIN + "regression_observations02.json"
            (root/path).write_bytes(b'{"runs":[]}')
            db.row_factory = sqlite3.Row
            db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,agent,payload)")
            inputs = installed.Inputs(root,db)
            inputs.raw(path)
            ref = inputs.files[path]
            for eid, agent, signed in ((1, "worker", ref), (2, "main", dict(ref,path=path.replace("02.json","01.json"))),
                                       (3, "main", ref)):
                payload = json.dumps({"kind":"R122_INSTALLED_REGRESSIONS","evidence":signed})
                db.execute("INSERT INTO events VALUES(?, 'PROGRESS', ?, ?)", (eid,agent,payload))
            for eid in (1, 2):
                with self.assertRaisesRegex(installed.Refused,"MAIN_OBSERVATION_REQUIRED"):
                    records.guards(inputs, {"event_id":eid, "evidence":ref})
            with self.assertRaisesRegex(installed.Refused,"MISSING_NEGATIVE_GUARD"):
                records.guards(inputs, {"event_id":3, "evidence":ref})
            replacement = root / "replacement.json"
            replacement.write_bytes(b'{"runs":[1]}')
            replacement.replace(root/path)
            with self.assertRaisesRegex(installed.Refused,"CHANGED_EVIDENCE"):
                records.guards(inputs, {"event_id":3, "evidence":ref})


class RetainedAttribution(unittest.TestCase):
    def test_real_owner_large04_retains_ordinary_proofs_but_repeats_paid_inputs(self):
        live=Path(installed.__file__).resolve().parents[2]
        root=records.WAVE+"pair_large04"
        _, _, i = historical_fixture()
        with closing(i.conn):
            observed=i.value(root+".json",{"path":root+".json","sha256":"69a958ceab41fe15397941a680ba665bc6469a586ecb98f40833084ba9802e7e"})
            w=i.value(root+".wait.json",{"path":root+".wait.json","sha256":"9956d5b4dd31709d5cac120f2cb870cd2c2b0be4add0076e8d2c01282b5c381e"})
            self.assertEqual(w["result"],i.files[root+".json"])
            self.assertEqual(i.bound(w["original_wait"])["actual_child_exit_code"],0)
            self.assertTrue(w["owned_job_quiescent"])
            ref=observed["separate_formal_input_diagnostic"]
            self.assertEqual(ref["sha256"],"03c129ff15b805e87c82720a6e07b8193b426895034d7f7246c9ede91eb32584")
            trace=i.bound(ref)
            accounting=trace["ordinary_production_formal"]["counts"]["publication_input_scopes"][-1]
            self.assertEqual((accounting["borrowed_paths"],accounting["borrowed_hits"]),(0,0))
            self.assertEqual((accounting["ordinary_record_reads"]["cold"],accounting["ordinary_record_reads"]["hits"]),(11,76))
            paid,one,old=measurements.paid_residual_bindings(i)
            self.assertEqual(records.retained_input_rows(trace,paid),(829327468,221917017))
            self.assertLess(one,829327468)
            with self.assertRaisesRegex(ValueError,"MEASURED_REPEATED_PAID_PARENT_CONTENT"):
                measurements.retained_formal(i,observed,i.files[root+".wait.json"],ref)

    def test_native_job_memory_survives_separate_membership_gap_and_rejects_foreign_handles(self):
        root=Path(installed.__file__).resolve().parents[2]
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.row_factory=sqlite3.Row
            inputs=installed.Inputs(root,conn)
            result=records.calibrated_native_resources(inputs)
            self.assertEqual(result["job_peak_commit_bytes"],61267968)
            self.assertEqual(result["process_peak_working_set_bytes"],51912704)
            base=records.RESOURCE_CALIBRATION+"native_job_calibration02"
            wait=inputs.value(base+".wait.json")
            detail=inputs.bound(wait["resource_samples_ref"])
            start=inputs.value(base+".start.json")
            changed=copy.deepcopy(detail)
            changed["samples"][1]["membership"]={"error":"ERROR_MORE_DATA","winerror":234}
            observed=records.checked_native_resources(changed,start,wait)
            self.assertEqual(observed["query_or_membership_gaps"]["membership"],1)
            self.assertEqual(observed["job_peak_commit_bytes"],result["job_peak_commit_bytes"])
            for field,change in (("worker",{"creation_filetime":1}),("job_limits",{"active_limit":32}),
                                 ("worker_memory",{"error":"missing original memory"})):
                changed=copy.deepcopy(detail)
                changed["after_original_exit"][field].update(change)
                with self.assertRaises(ValueError):
                    records.checked_native_resources(changed,start,wait)
            forged=copy.deepcopy(detail)
            other=next(m for row in forged["samples"] for m in row["membership"]["members"] if m["kind"]=="other")
            other["parent_pid"]=1
            with self.assertRaisesRegex(ValueError,"UNRELATED_OR_UNQUALIFIED_NATIVE_MEMBER"):
                records.checked_native_resources(forged,start,wait)

    def test_original_historical_grant_actor_and_callback_proof_match_signed_output(self):
        root=Path(installed.__file__).resolve().parents[2]
        _, _, inputs = historical_fixture()
        with closing(inputs.conn):
            sample=inputs.value(records.MEASURE06+"pair_large06.json")
            parent=sample["originals"][0]
            before=records.original_entry(inputs,parent)
            proof=records.original_finish_proof(inputs,parent,before)
            self.assertEqual(proof,"b949de1f6ba2fa486b06fd42935462fc32d226bd68e27c8c52c2914d3135b555")
            changed=copy.deepcopy(before)
            changed["grant"]["actor"]="/unrelated-original-worker"
            with self.assertRaisesRegex(ValueError,"HISTORICAL_ISSUING_ACTOR_LEASE_FENCE_AND_ACK"):
                records.original_finish_proof(inputs,parent,changed)

    def test_separate_file_objects_charge_real_content_and_guard_opens(self):
        from fresh_artifact import canonical_hash
        paths=["A.olean","B.olean"]
        data=dict(file_guard_opens=2,file_guard_open_attempts=2,artifact_opens=2,content_and_file_guard_opens=4,
                  file_guard_open_paths=paths,physical_new_paths=paths,physical_new_path_count=2,
                  physical_new_paths_sha256=canonical_hash(paths),file_guard_open_paths_sha256=canonical_hash(paths))
        measurements.verify_separate_file_guards(data,2,with_contents=True)
        for mutation in (dict(file_guard_open_attempts=3),dict(content_and_file_guard_opens=2),
                         dict(file_guard_open_paths=["A.olean","other.olean"]),dict(file_guard_open_paths_sha256="0"*64)):
            with self.assertRaises(ValueError):
                measurements.verify_separate_file_guards(dict(data,**mutation),2,with_contents=True)
        cold=dict(file_guard_opens=0,file_guard_open_attempts=0,artifact_opens=2,content_and_file_guard_opens=2,
                  file_guard_open_paths=[],file_guard_open_paths_sha256=canonical_hash([]))
        measurements.verify_separate_file_guards(cold,2,with_contents=False)
        with self.assertRaises(ValueError):
            measurements.verify_separate_file_guards(cold,2,with_contents=True)
        warm=dict(cold,artifact_opens=0,content_and_file_guard_opens=0)
        measurements.verify_separate_file_guards(warm,0,with_contents=True)
        with self.assertRaises(ValueError):
            measurements.verify_separate_file_guards(dict(warm,file_guard_opens=1),0,with_contents=True)

    def test_measured_sql_is_disjoint_and_occurrence_order_preserves_each_paid_read(self):
        live=Path(installed.__file__).resolve().parents[2]
        path=live/(records.PROVIDER_ROOT+"calibration05/smoke.json")
        raw=path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"0151c318bc60be10b2ba42199510da1fd8a149d0613729f8ddde034ce3187d41")
        doc=json.loads(raw)
        self.assertEqual(doc["observer"]["sha256"],records.FINAL_OBSERVERS["formal_input_observer_v5.py"])
        trace=doc["trace"]
        records.retained_occurrences(trace)
        self.assertEqual(records.retained_sql_accounting(trace),8208)
        self.assertEqual(trace["overlap_unattributed_process_io"][3],25000)
        for field in ("exclusive_sql_process_io","still_unattributed_process_io","unobserved_process_io"):
            changed=copy.deepcopy(trace)
            changed[field][3]+=1
            with self.assertRaisesRegex(ValueError,"SEPARATE_SQL"):
                records.retained_sql_accounting(changed)
        changed=copy.deepcopy(trace)
        changed["sql_queries"][0]["io"][3]+=1
        with self.assertRaisesRegex(ValueError,"SQL_QUERY_NATIVE_IO_CONSERVATION"):
            records.retained_sql_accounting(changed)
        for kind in ("first_again","drop","read_bytes","other_caller"):
            changed=copy.deepcopy(trace)
            repeated=next(x for x in changed["occurrence_order"] if x["successful_content_read"] and x["previous_full_read"] is not None)
            if kind=="first_again":
                repeated["previous_full_read"]=None
            elif kind=="drop":
                changed["occurrence_order"].pop()
            elif kind=="read_bytes":
                repeated["exclusive_transfer"]+=1
            else:
                repeated["caller"]=len(changed["call_sites"])
            with self.assertRaises(ValueError):
                records.retained_occurrences(changed)

    def test_conserved_nested_native_reads_and_unknown_bytes(self):
        ref=("old.olean",100,"a"*64)
        def row(reader,reads,first,repeat):
            return {"reader":reader,"publication":"B","ordinary_parent":None,"path":ref[0],"bytes":ref[1],
                    "sha256":ref[2],"calls":1,"full_content_reads":reads,"full_content_bytes":reads*ref[1],
                    "first_content_bytes":first,"repeated_content_bytes":repeat,"first_native_read_bytes":first,
                    "repeated_native_read_bytes":repeat,"exclusive_process_io":[1,0,0,first+repeat,0,0],
                    "inclusive_process_io":[2,0,0,first+repeat+50,0,0]}
        trace={"pre":[0]*6,"post":[4,0,0,225,0,0],"rows":[row("original_leaf_file",1,100,0),
            row("original_fresh_regular",1,0,100)],"recorded_calls":2,"classified_exclusive_process_io":[2,0,0,200,0,0],
            "unobserved_process_io":[0]*6,"overlap_unattributed_process_io":[1,0,0,25,0,0],"failed_read_process_io":[1,0,0,0,0,0]}
        self.assertEqual(records.retained_input_rows(trace,{ref}),(100,25))
        for bad in (dict(trace,post=[4,0,0,200,0,0]),dict(trace,rows=trace["rows"][:1]),dict(trace,rows=trace["rows"]*2)):
            with self.assertRaises(ValueError):
                records.retained_input_rows(bad,{ref})
        bad=copy.deepcopy(trace)
        second=bad["rows"][1]
        second.update(first_content_bytes=100,repeated_content_bytes=0,first_native_read_bytes=100,repeated_native_read_bytes=0)
        with self.assertRaisesRegex(ValueError,"COMPLETE_PROCESS_IO_CONSERVATION"):
            records.retained_input_rows(bad,{ref})

    def test_exact_historical_snapshot_is_bounded_readonly_and_query_scoped(self):
        manifest, _, inputs = historical_fixture()
        with closing(inputs.conn):
            self.assertEqual(manifest["memory_database_bytes"], 983040)
            for table, count in manifest["row_counts"].items():
                self.assertEqual(inputs.conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0], count)
            with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                inputs.conn.execute("DELETE FROM events")
            with self.assertRaisesRegex(ValueError, "HISTORICAL_FIXTURE_QUERY_NOT_CAPTURED"):
                inputs.query("SELECT * FROM events WHERE event_id=?", (2147483647,))

    def test_exact_historical_snapshot_rejects_changed_database_bytes(self):
        from unittest.mock import patch
        original = Path.read_bytes
        def corrupt(path):
            raw = original(path)
            if path.name == "historical-snapshot.sqlite":
                return raw[:-1] + bytes((raw[-1] ^ 1,))
            return raw
        with patch.object(Path, "read_bytes", corrupt):
            with self.assertRaisesRegex(ValueError, "HISTORICAL_FIXTURE_BINDING"):
                historical_fixture()



class GivenInputsProject(IsolatedProject):
    """Small synthetic inputs for issuer behavior given prerequisite qualification.

    No historical native proof is modeled here. The actual source owners, Main
    commitment, file sealing, selected assets, SQL pins, writer and getter run.
    """

    def __init__(self, root, cleanup=None):
        if cleanup:
            cleanup(self.close)
        self.root = root.resolve()
        self.live = Path(installed.__file__).resolve().parents[2]
        self.fixture_files = {}
        (self.root / ".coord").mkdir()
        self.db = sqlite3.connect(self.root / ".coord/state.sqlite", isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL, event_type TEXT NOT NULL, agent TEXT DEFAULT '',
                task_id TEXT DEFAULT '', run_id TEXT DEFAULT '', build_id TEXT DEFAULT '',
                object_id TEXT DEFAULT '', payload TEXT NOT NULL DEFAULT '{}');
            CREATE INDEX idx_events_build ON events(build_id);
        """)
        for path in installed.VERSIONS:
            self.copy(path)
        self.load_private_issuer()
        self.db.execute(
            "INSERT INTO events(event_id,ts,event_type,agent,build_id,payload) VALUES(1,?,'BUILD_PASS','main',?,?)",
            ("2000-01-01T00:00:00Z", "B-20261118T050603Z-2ae406e2",
             json.dumps({"UNIT_FIXTURE_ONLY": True})))
        asset = "R12-P02-PRIME-CHARACTER-SHEAR-AND-TRACKED-BINARY"
        contract = {"asset_id": asset, "accepted_scope": "UNIT_FIXTURE_ONLY",
                    "dependency_asset_ids": []}
        document = {"schema": "UNIT_FIXTURE_ONLY_CONTRACTS", "assets": [contract]}
        self.obj(records.FROZEN_CONTRACTS, document)
        self.obj(records.CONTRACTS, document)
        acceptance = self.obj("work/unit-fixture/acceptance.json", {
            "asset_id": asset, "contract_sha256": records.digest(records.canonical(contract)),
            "UNIT_FIXTURE_ONLY": True})
        self.certificate = {"asset_id": asset, "acceptance": acceptance}
        self.raw(records.REGISTRY, records.canonical(self.certificate) + b"\n")
        self.olean = "work/unit-fixture/subject.olean"
        self.raw(self.olean, b"UNIT_FIXTURE_ONLY\n" * 4096)
        self.fixed_files = [records.BASELINE,
            records.MAIN + "verified_complete_l4_validate_baseline01.json",
            records.MAIN + "cross_grant_observations01.json", self.olean]
        for path in self.fixed_files[:-1]:
            self.obj(path, {"UNIT_FIXTURE_ONLY": True})
        guard = self.obj(records.MAIN + "regression_observations01.json",
                         {"UNIT_FIXTURE_ONLY": True})
        self.request = {"schema": installed.SCHEMA,
                        "versions": [self.reference(p) for p in installed.VERSIONS],
                        "guards": self.commit("R122_INSTALLED_REGRESSIONS", guard),
                        "cross_grants": {"UNIT_FIXTURE_ONLY": True},
                        "l4": {"UNIT_FIXTURE_ONLY": True}}
        self.given_refs = {p:self.reference(p) for p in self.fixed_files}
        self.payload = self.authorize()

    def obj(self, path, value):
        raw = json.dumps(value, ensure_ascii=False, indent=2).encode()
        if path == records.CONTRACTS:
            raw += b" " * max(0, 65536 - len(raw))
        return self.raw(path, raw)

    def given_evaluate(self, root, conn, payload):
        # CLI opens its own real connection; context checks the same private DB.
        assert root.resolve() == self.root and payload == self.payload
        self.issuer.context(root, conn)
        inputs = self.issuer.Inputs(root, conn)
        request = inputs.commitment(payload["authorization_event"],
                                    "R122_PERFORMANCE_ISSUE_AUTHORIZED", payload["request"])
        assert request["schema"] == installed.SCHEMA
        self.issuer.versions(inputs, request["versions"], installed.VERSIONS)
        for path, reference in self.given_refs.items():
            inputs.raw(path, reference)
        guard = request["guards"]
        inputs.commitment(guard["event_id"], "R122_INSTALLED_REGRESSIONS", guard["evidence"])
        passes = inputs.query(records.SQL_PAID_PASSES, ("B-20261118T050603Z-2ae406e2",))
        assert passes == [{"event_id": 1}], "UNIT_GIVEN_PASS_PRECONDITION"
        selected = self.issuer.selected_asset_versions(inputs, self.certificate)
        return {"schema": installed.SCHEMA, "selected_assets": selected,
                "request": payload, "files": inputs.files, "rows": inputs.rows,
                "conditional_certificate": self.certificate,
                "issuer_project": str(root.resolve()), "stage": "P02_MATH_ONLY",
                "version": records.digest(records.canonical(request["versions"]))}



class PerformanceAcceptance(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=short_fixture_parent(tempfile.gettempdir()))
        self.addCleanup(temporary.cleanup)
        fixture = GivenInputsProject if self._testMethodName in ('test_complete_isolated_chain_issues_once_and_detects_later_drift', 'test_later_duplicate_original_pass_revokes_an_issued_authority', 'test_normal_command_and_real_guarded_large_same_size_replacement') else IsolatedProject
        self.f = fixture(Path(temporary.name).resolve(), self.addCleanup)

    def count(self):
        return self.f.db.execute("SELECT COUNT(*) FROM events WHERE event_type='PERF_ACCEPTED'").fetchone()[0]

    def test_complete_isolated_chain_issues_once_and_detects_later_drift(self):
        """Issuer/cache/CLI behavior given prerequisite qualification; no full qualification credit."""
        from unittest.mock import patch
        with patch.object(self.f.issuer, "evaluate", side_effect=self.f.given_evaluate) as assumed_inputs:
            f = self.f
            # A later signed report may supersede the first one without modifying it.
            path = records.MAIN + "regression_observations02.json"
            prior = f.request["guards"]["evidence"]["path"]
            ref = f.raw(path, (f.root/prior).read_bytes())
            f.request["guards"] = f.commit("R122_INSTALLED_REGRESSIONS", ref)
            f.payload = f.authorize()
            eid = f.issuer.issue(f.root,f.db,f.payload)
            self.assertEqual(eid,f.issuer.issue(f.root,f.db,f.payload))
            self.assertEqual(self.count(),1)
            valid = f.issuer.validated_performance_authority(f.root,f.db)
            self.assertEqual(valid["event_id"],eid)
            contracts = f.read(records.CONTRACTS)
            contracts["assets"].append({"asset_id":"UNRELATED-NEW-TEST-ASSET"})
            f.obj(records.CONTRACTS,contracts)
            with (f.root/records.REGISTRY).open("ab") as ledger:
                ledger.write(b'{"asset_id":"UNRELATED-NEW-TEST-ASSET","acceptance":{"path":"unrelated"}}\n')
            self.assertEqual(f.issuer.validated_performance_authority(f.root,f.db),valid)
            self.assertEqual(f.issuer.issue(f.root,f.db,f.payload),eid)
            self.assertEqual(self.count(),1)
            self.assertEqual(f.db.execute("SELECT COUNT(*) FROM events WHERE event_type='PERF_PORTFOLIO_CONTINUITY'").fetchone()[0],1)
            f.db.execute("PRAGMA query_only=ON")
            with f.issuer.read_only_report(f.root,f.db):
                self.assertEqual(f.issuer.validated_performance_authority(f.root,f.db),valid)
            f.db.execute("PRAGMA query_only=OFF")
            with self.assertRaisesRegex(ValueError,"QUERY_ONLY"):
                with f.issuer.read_only_report(f.root,f.db):
                    pass
            relevant = next(r for r in contracts["assets"] if r["asset_id"] == "R12-P02-PRIME-CHARACTER-SHEAR-AND-TRACKED-BINARY")
            original_scope = relevant["accepted_scope"]
            relevant["accepted_scope"] = original_scope + " drift"
            f.obj(records.CONTRACTS,contracts)
            self.assertIsNone(f.issuer.validated_performance_authority(f.root,f.db))
            relevant["accepted_scope"] = original_scope
            f.obj(records.CONTRACTS,contracts)
            path = f.root/"tools/coordinator/scoped_paid_windows_change_bindings_r12.py"
            path.write_bytes(path.read_bytes()+b"\n")
            self.assertIsNone(f.issuer.validated_performance_authority(f.root,f.db))
        assumed_inputs.assert_called()

    def test_normal_command_and_real_guarded_large_same_size_replacement(self):
        """Issuer/cache/CLI behavior given prerequisite qualification; no full qualification credit."""
        from unittest.mock import patch
        with patch.object(self.f.issuer, "evaluate", side_effect=self.f.given_evaluate) as assumed_inputs:
            import argparse
            import contextlib
            import io
            import os
            import tasks
            from unittest.mock import patch
            f = self.f
            args = argparse.Namespace(root=str(f.root),db=str(f.root/".coord/state.sqlite"),actor="main",
                event_type="PERF_ACCEPTED",payload=json.dumps(f.payload),task_id="",run_id="",build_id="",object_id="",agent="",
                _control_plane="worker")
            with patch.object(tasks, "_static_performance_acceptance_r122", f.issuer), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertNotEqual(tasks.cmd_event(args),0)
                self.assertEqual(self.count(),0)
                args._control_plane = "main"
                self.assertEqual(tasks.cmd_event(args),0)
            body = json.loads(f.db.execute("SELECT value FROM meta WHERE key=?",(installed.AUTHORITY,)).fetchone()[0])["verified"]
            rel = next(p for p in body["checkpoints"] if p.endswith(".olean"))
            path = f.root/rel
            original = path.stat()
            with path.open("r+b") as file:
                old = file.read(1); file.seek(0); file.write(bytes([old[0] ^ 1]))
            os.utime(path, ns=(original.st_atime_ns,original.st_mtime_ns))
            self.assertIsNone(f.issuer.validated_performance_authority(f.root,f.db))
        assumed_inputs.assert_called()

    def test_handcrafted_event_and_partial_or_foreign_request(self):
        f = self.f
        f.db.execute("INSERT INTO events(ts,event_type,agent,payload) VALUES('t','PERF_ACCEPTED','main','{}')")
        self.assertIsNone(f.issuer.validated_performance_authority(f.root,f.db))
        for payload in ({}, {"authorization_event":f.payload["authorization_event"],"request":{"path":"elsewhere.json"}}):
            with self.assertRaises(ValueError):
                f.issuer.issue(f.root,f.db,payload)
        with self.assertRaises(ValueError):
            installed.issue(f.root,f.db,f.payload)
        self.assertEqual(self.count(),1)

    def test_cold_only_within_grant_and_lost_source_decline(self):
        f = self.f
        report = f.read(f.cross["evidence"]["path"])
        original = copy.deepcopy(report)
        wait = f.read(report["waits"][0]["path"])
        base = f.read(wait["result"]["path"])
        for mutation in ("cold_only","within_grant","source_version","parent_recompile","linear_name_rebind","duplicate","equal_count_path_swap","consumer_opens","counterfeit_skipped_callback","zero_opens_hidden_io","zero_opens_hidden_cpu"):
            with self.subTest(mutation=mutation):
                report, sample = copy.deepcopy(original),copy.deepcopy(base)
                if mutation == "cold_only":
                    sample["phases"][3]["counts"]["artifact_opens"] = sample["phases"][3]["canonical"]["files"]
                elif mutation == "within_grant":
                    sample["originals"][1] = sample["originals"][0]
                elif mutation == "source_version":
                    sample["provider_sources"] = {}
                elif mutation == "linear_name_rebind":
                    sample["phases"][3]["counts"]["namespace_rebound_file_handles"] = sample["phases"][3]["canonical"]["files"]
                elif mutation == "parent_recompile":
                    sample["parent_recompilations"] = 1
                elif mutation == "equal_count_path_swap":
                    sample["phases"][3]["counts"]["changed_path_differential"]["actual_set_sha256"] = "0"*64
                elif mutation == "consumer_opens":
                    sample["phases"][2]["counts"]["artifact_opens"] = 1
                elif mutation == "counterfeit_skipped_callback":
                    sample["phases"][4]["counts"].update(whole_map_hits=1,held_row_hits=0)
                elif mutation == "zero_opens_hidden_io":
                    phase = sample["phases"][2]
                    phase["after"]["io"][3] = phase["before"]["io"][3] + 19403645353
                    phase["io"][3] = 19403645353
                elif mutation == "zero_opens_hidden_cpu":
                    phase = sample["phases"][2]
                    phase["after"]["cpu_ns"] = phase["before"]["cpu_ns"] + 107562500000
                    phase["cpu_s"] = 107.5625
                prefix = wait["result"]["path"][:-len(".json")]
                for index, phase in enumerate(sample["phases"]):
                    f.obj(prefix+"."+str(index)+"_"+phase["phase"]+".complete.json",phase)
                result = f.obj(wait["result"]["path"],sample)
                report["waits"][0] = f.obj(report["waits"][0]["path"],dict(wait,result=result))
                if mutation == "duplicate":
                    report["waits"][1:] = [report["waits"][0]] * 2
                ref = f.obj(f.cross["evidence"]["path"],report)
                f.request["cross_grants"] = f.commit("R122_MEASURED_CROSS_GRANT_INPUTS",ref)
                with self.assertRaises(ValueError):
                    f.issuer.issue(f.root,f.db,f.authorize())
        self.assertEqual(self.count(),0)

    def test_real_large02_zero_opens_still_repeats_native_work(self):
        f = self.f
        folder = records.CROSS.rsplit("/",1)[0]+"/pair_large02"
        wait = f.src.value(folder+".wait.json",{"path":folder+".wait.json",
            "sha256":"f2f4653ba28c18faf071c17e90dd519e0ff1f8bf0ce412dfa04e32f49020a7da"})
        sample = f.src.bound(wait["result"])
        self.assertEqual(wait["native_exit_code"],2)
        completed = [f.src.value(folder+"."+str(i)+"_"+p["phase"]+".complete.json") for i,p in enumerate(sample["phases"])]
        self.assertEqual(completed,sample["phases"])
        cold,_,formal,prepare,finish = completed
        self.assertEqual(formal["counts"]["artifact_opens"],0)
        self.assertEqual(formal["io"],[a-b for a,b in zip(formal["after"]["io"],formal["before"]["io"])])
        self.assertEqual(formal["io"][3],19403645353)
        with self.assertRaisesRegex(installed.Refused,"HOT_OS_IO_OR_CPU_REPEATS_COLD_WORK"):
            records.verify_native_hot_work(cold,(prepare,finish,formal))

    def test_genuine_paid_repetition_and_unowned_dynamic_inputs(self):
        f=self.f
        paid,distinct,baseline=measurements.paid_residual_bindings(f.src)
        observed=f.src.value(records.RESIDUAL02+"provenance_residual02.json")
        groups=records.residual_rows(observed,paid)
        self.assertEqual(groups,{".olean":(815,441361064),".setup.json":(408,2505917055)})
        self.assertLess(distinct,baseline)
        path=f.read(f.cross["evidence"]["path"])["residual_wait"]
        hot=f.read(records.MEASURE03+"pair_large03.json")
        checked=f.issuer._measurements.verify_residual(f.issuer.Inputs(f.root,f.db),path,hot)
        self.assertEqual(checked["target"],hot["originals"][0]["id"])
        f.issuer._measurements.bounded_formal_reads(hot,checked["unique_paid_bytes"])
        actual=f.src.value(records.MEASURE03+"pair_large03.json")
        with self.assertRaisesRegex(ValueError,"FULL_RETAINED_CONSUMER_READER_ATTRIBUTION_REQUIRED"):
            f.issuer._measurements.bounded_formal_reads(actual,checked["unique_paid_bytes"])
        wrong=copy.deepcopy(hot)
        wrong["provider_sources_after"]={}
        with self.assertRaisesRegex(ValueError,"RESIDUAL_WORKLOAD_OR_VERSION"):
            f.issuer._measurements.verify_residual(f.issuer.Inputs(f.root,f.db),path,wrong)
        trimmed=dict(observed,successful_original_file_reads=observed["successful_original_file_reads"][:-1])
        with self.assertRaisesRegex(ValueError,"INCOMPLETE_ORIGINAL_FILE_ATTRIBUTION"):
            records.residual_rows(trimmed,paid)

    def test_later_duplicate_original_pass_revokes_an_issued_authority(self):
        """Issuer/cache/CLI behavior given prerequisite qualification; no full qualification credit."""
        from unittest.mock import patch
        with patch.object(self.f.issuer, "evaluate", side_effect=self.f.given_evaluate) as assumed_inputs:
            f=self.f
            f.issuer.issue(f.root,f.db,f.payload)
            self.assertIsNotNone(f.issuer.validated_performance_authority(f.root,f.db))
            bid="B-20261118T050603Z-2ae406e2"
            f.db.execute("INSERT INTO events(ts,event_type,agent,build_id,payload) VALUES(?,'BUILD_PASS','main',?,'{}')",
                         ("2026-12-01T00:00:00Z",bid))
            self.assertIsNone(f.issuer.validated_performance_authority(f.root,f.db))
        assumed_inputs.assert_called()

    def test_streamed_rows_reject_substitution_reordering_and_partial_hash(self):
        import gzip
        from theorem_tree_leaf import canonical
        project=self.f.live
        rows=[]
        for n in (1,2):
            binding={"path":"art/"+str(n),"bytes":n,"sha256":hashlib.sha256(bytes(n)).hexdigest()}
            rows.append(dict(module="M"+str(n),binding=binding,ordinal=n,opened_path=str(project/binding["path"]),
                             original_full_hash_bytes=n,original_full_hash_sha256=binding["sha256"]))
        def sha(key):
            return hashlib.sha256(b"".join(canonical([r["module"],key(r)]) for r in rows)).hexdigest()
        signed={"files":2,"bytes":3,"sha256":sha(lambda r:r["binding"])}
        counts={"original_full_hash_observations":2,"ordered_observed_path_sha256":sha(lambda r:r["binding"]["path"]),
                "recomputed_canonical_sha256":signed["sha256"]}
        def check(entries,which=None):
            raw=gzip.compress(b"".join(json.dumps(r).encode()+b"\n" for r in entries))
            records.verify_stream_rows(raw,signed,counts,project,parent_membership=which)
        check(rows)
        first=rows[0]["binding"]
        matched=(first["path"],first["bytes"],first["sha256"])
        old={"files":1,"bytes":1,"sha256":hashlib.sha256(canonical([rows[0]["module"],first])).hexdigest()}
        which={"added":{rows[-1]["opened_path"]},"candidates":{matched},"signed":old}
        check(rows,which)
        self.assertEqual(which["members"],{matched})
        for changed in (dict(added={rows[0]["opened_path"]}),dict(signed=dict(old,sha256="0"*64))):
            with self.assertRaisesRegex(ValueError,"PRECEDING_GUARDED_PARENT_MAP"):
                check(rows,dict(which,**changed))
        for bad in (rows[:1],rows[::-1],[rows[0],dict(rows[1],original_full_hash_bytes=1)],
                    [rows[0],dict(rows[1],opened_path=rows[0]["opened_path"])],
                    [rows[0],dict(rows[1],original_full_hash_sha256="0"*64)]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_validated_only_l4_and_substituted_native_identity(self):
        f = self.f
        report = f.read(f.l4["evidence"]["path"])
        intent_path=f.l4["evidence"]["path"].replace("measurement.json","intent.json")
        intent=f.read(intent_path)
        for remove in (records.MAIN+"measured_l4_command05.py",records.MAIN+"measured_l4_command04.py",records.PARENT_INPUTS,records.ORDINARY_INPUTS):
            f.obj(intent_path,dict(intent,inputs=[x for x in intent["inputs"] if x["path"]!=remove]))
            with self.assertRaisesRegex(ValueError,"ORIGINAL_L4_V05|INSTALLED_SOURCE_VECTOR"):
                f.issuer._measurements.verify_l4_measurement(f.issuer.Inputs(f.root,f.db),f.l4["evidence"],report)
        f.obj(intent_path,intent)
        rel = report["transaction_after"]["path"]
        data = f.read(rel)
        data["state"] = "VALIDATED"
        report["transaction_after"] = f.obj(rel,data)
        ref = f.obj(f.l4["evidence"]["path"],report)
        f.request["l4"] = f.commit("R122_MEASURED_ORIGINAL_L4",ref)
        with self.assertRaises(ValueError):
            f.issuer.issue(f.root,f.db,f.authorize())
        f.db.execute("UPDATE events SET build_id='substituted' WHERE event_id=61705")
        with self.assertRaises((KeyError,ValueError)):
            f.issuer.issue(f.root,f.db,f.payload)
        self.assertEqual(self.count(),0)

    def test_swapping_the_reviewed_observer_or_forging_completion_fails(self):
        f = self.f
        report = f.read(f.cross["evidence"]["path"])
        wait_ref = report["waits"][0]
        prefix = wait_ref["path"][:-len(".wait.json")]
        intent = f.read(prefix+".intent.json")
        f.obj(prefix+".intent.json",dict(intent,supervisor=intent["worker"]))
        with self.assertRaisesRegex(ValueError,"REAL_SUPERVISOR_DISPATCH"):
            f.issuer.issue(f.root,f.db,f.payload)
        f.obj(prefix+".intent.json",intent)
        completion = prefix+".3_prepare.complete.json"
        forged = f.read(completion)
        forged["wall_s"] = 0
        f.obj(completion,forged)
        with self.assertRaisesRegex(ValueError,"ORIGINAL_PER_PHASE_COMPLETION"):
            f.issuer.issue(f.root,f.db,f.payload)
        self.assertEqual(self.count(),0)

    def test_distinct_cold_original_wait_target_and_final_source_are_required(self):
        f=self.f
        report=f.read(f.cross["evidence"]["path"])
        ref=report["independent_cold"]
        wait=f.read(ref["path"])
        raw=f.read(wait["result"]["path"])
        phase=raw["phases"][0]
        for mutation in ("hot_as_cold","wrong_target","different_version","cold_was_memo_hit"):
            with self.subTest(mutation=mutation):
                doc=copy.deepcopy(report)
                if mutation=="hot_as_cold":
                    doc["independent_cold"]=doc["waits"][1]
                else:
                    candidate=copy.deepcopy(raw)
                    obs=candidate["phases"][0]
                    if mutation=="wrong_target":
                        obs["bid"]=candidate["originals"][0]["id"]
                    elif mutation=="different_version":
                        candidate["provider_sources_after"]={}
                    else:
                        obs["counts"].update(artifact_opens=0,held_row_hits=phase["canonical"]["files"])
                    prefix=ref["path"][:-len(".wait.json")]
                    f.obj(prefix+".0_independent_cold_baseline.complete.json",obs)
                    m=f.obj(wait["result"]["path"],candidate)
                    doc["independent_cold"]=f.obj(ref["path"],dict(wait,result=m))
                with self.assertRaises(ValueError):
                    f.issuer._measurements.verify_cross_report(f.issuer.Inputs(f.root,f.db),doc,f.pairs)
        self.assertEqual(self.count(),0)

    def test_writer_pin_and_foreign_replay(self):
        """Issuer/writer behavior assuming guard qualification; no full guard credit."""
        from unittest.mock import patch
        with patch.object(self.f.issuer._records, "verify_guard_observations", return_value=None) as assumed_guards:
            from unittest.mock import patch
            f = self.f
            evaluate = f.issuer.evaluate
            def drift(*args):
                result = evaluate(*args)
                f.db.execute("UPDATE events SET agent='foreign' WHERE event_id=61705")
                return result
            with patch.object(f.issuer,"evaluate",side_effect=drift):
                with self.assertRaisesRegex(ValueError,"DATABASE_INPUT_CHANGED"):
                    f.issuer.issue(f.root,f.db,f.payload)
            self.assertEqual(self.count(),0)
        assumed_guards.assert_called()



class CurrentEngineeringFixture:
    """Small actual files and SQLite rows; no live database or native execution."""
    def __init__(self, root):
        self.root = root
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)")
        self.db.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,ts TEXT,event_type TEXT,agent TEXT,"
                        "task_id TEXT DEFAULT '',run_id TEXT DEFAULT '',build_id TEXT DEFAULT '',"
                        "object_id TEXT DEFAULT '',payload TEXT)")
        self.db.execute("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,state TEXT,owner_run_id TEXT,jsonl_raw TEXT)")
        self.db.execute("INSERT INTO tasks VALUES('TASK-PRIVATE','RUNNING','RUN-PRIVATE',?)",
                        (json.dumps({"write_set": ["work/session/private/"]}),))
        self.contract = {"asset_id": "A", "dependency_asset_ids": [], "artifact_generation": {}}
        self.acceptance = self.obj("work/session/private/acceptance.json",
                                  {"asset_id": "A", "contract_sha256": records.digest(records.canonical(self.contract))})
        self.certificate = {"schema": "MATH_ASSET_ACCEPTANCE_V2", "profile": "CURRENT_MATH_ASSET_V2",
                            "asset_id": "A", "acceptance": self.acceptance}
        self.op = {"op": "ACCEPT_BASE_ASSET", "record": self.certificate}
        self.obj(records.CONTRACTS, {"schema": "PRIVATE_CONTRACTS", "assets": [self.contract]})
        self.raw(records.REGISTRY, b"# preserved original line\n" + records.canonical(self.certificate) + b"\n")
        binding = {"schema": "L4_CHECKED_ACCEPTANCE_INPUTS_R12_V1",
                   "assets": [{"asset_id": "A", "contract_sha256": records.digest(records.canonical(self.contract)),
                               "certificate_sha256": records.digest(records.canonical(self.certificate)),
                               "evidence_sha256": "1" * 64, "snapshot_sha256": "2" * 64}]}
        self.checked = {"0": {"operation_sha256": records.digest(records.canonical(self.op)), "binding": binding}}
        self.original = self.committed("TX-OLD")
        self.folder = "work/session/private/measure"
        preserved = [self.original, self.ref(records.REGISTRY), self.acceptance]
        predicates = ["PATH_SHA256:" + x["path"] + "=" + x["sha256"] for x in preserved]
        self.prepared = {"transaction_id": "TX-NEW", "state": "PREPARED", "actor": "main",
                         "task_id": "TASK-PRIVATE", "attempt_id": "PRIVATE-ATTEMPT", "fencing_generation": 1,
                         "operations": [self.op], "expected_writes": [records.REGISTRY],
                         "preconditions": predicates, "postconditions": predicates,
                         "operations_applied": [], "files_changed": [], "receipt": ""}
        self.prepared_ref = self.obj("work/transactions/TX-NEW.json", self.prepared)
        self.request = {"schema": records.CURRENT_MEASURE_SCHEMA, "original_transaction": self.original,
                        "prepared_transaction": self.prepared_ref, "output": self.folder}
        self.request_ref = self.obj("work/session/private/request.json", self.request)
        phase = self.event(measurements.CURRENT_MEASURE_AUTH, self.request_ref)
        self.payload = {"authorization_event": phase["event_id"], "request": self.request_ref}

    def close(self):
        self.db.close()

    def raw(self, path, raw):
        full = self.root / path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(raw)
        return self.ref(path)

    def obj(self, path, value):
        return self.raw(path, records.canonical(value) + b"\n")

    def ref(self, path):
        raw = (self.root / path).read_bytes()
        return {"path": path, "bytes": len(raw), "sha256": records.digest(raw)}

    def read(self, path):
        return json.loads((self.root / path).read_bytes())

    def event(self, kind, ref):
        row = self.db.execute("INSERT INTO events(ts,event_type,agent,task_id,run_id,payload) VALUES"
                              "('2026-11-29T00:00:00Z','PROGRESS','main','TASK-PRIVATE','RUN-PRIVATE',?)",
                              (json.dumps({"kind": kind, "evidence": ref}),))
        return {"event_id": row.lastrowid, "evidence": ref}

    def inputs(self):
        return records.Inputs(self.root, self.db)

    def committed(self, txid, prepared=None):
        tx = copy.deepcopy(prepared) if prepared is not None else {
            "transaction_id": txid, "actor": "main", "task_id": "TASK-PRIVATE",
            "attempt_id": "PRIVATE-ATTEMPT", "fencing_generation": 1,
            "operations": [self.op], "expected_writes": [records.REGISTRY],
            "preconditions": [], "postconditions": []}
        ledger = {records.REGISTRY: self.ref(records.REGISTRY)["sha256"]}
        tx.update(state="COMMITTED", operations_applied=["ACCEPT_BASE_ASSET"], files_changed=[],
                  ledger_hash_before=ledger, ledger_hash_after=ledger, l4_checked_inputs=self.checked,
                  commit_decision_schema="SQLITE_COMMIT_RECEIPT_V1", projection_journal_completed=True,
                  projection_journal_result={"outcome": "COMMITTED"},
                  receipt="work/receipts/" + txid + ".receipt.json")
        applied = {k: v for k, v in tx.items() if k not in ("applied_at", "ledger_hash_before", "ledger_hash_after",
                   "receipt", "projection_journal_result", "projection_journal_completed")}
        applied.update(state="APPLYING", operations_applied=[], files_changed=[], handoff_sha256="")
        tx["record_sha256"] = measurements._applying_record_hash(applied)
        receipt = {k: tx[k] for k in ("transaction_id", "task_id", "state", "record_sha256",
                    "ledger_hash_before", "ledger_hash_after", "operations_applied", "files_changed")}
        self.obj(tx["receipt"], receipt)
        self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",
                        (measurements._commit_decision_key(txid), records.canonical(receipt).decode()))
        return self.obj("work/transactions/" + txid + ".json", tx)

    @staticmethod
    def identity(pid=1024, terminal=True):
        import sys
        image = str(Path(sys.executable).resolve())
        calls = ["GetProcessId:pid_before", "GetProcessTimes:creation_filetime_before",
                 "QueryFullProcessImageNameW", "WaitForSingleObject:zero_timeout"]
        if terminal:
            calls.append("GetExitCodeProcess")
        calls += ["GetProcessId:pid_after", "GetProcessTimes:creation_filetime_after"]
        return {"native_supported": True, "api_calls": calls,
                "pid_before": pid, "pid_after": pid, "creation_filetime_before": 134404704000000000,
                "creation_filetime_after": 134404704000000000, "image_path": image,
                "image_utf16_units": len(image.encode("utf-16-le")) // 2,
                "wait_result": 0 if terminal else 0x102, "terminal_exit_code": 0 if terminal else None, "failures": []}

    @staticmethod
    def interval(pid=1024, returncode=0):
        return {"schema": records._resource_native.CURRENT_ORIGINAL_INTERVAL_SCHEMA,
                "handle_origin": "BORROWED_ORIGINAL_POPEN_HANDLE",
                "original_handle_value": 128, "terminal_handle_value": 128,
                "same_handle_object": True, "handle_closed": False, "popen_pid": pid,
                "process_returncode": returncode, "terminal_image_state": "OBSERVED"}

    def waited(self):
        identity = self.identity()
        return {"schema": records.CURRENT_OBSERVATION_SCHEMA, "failure": None, "actual_exit": 0,
                "terminated_member_pids": [], "mathematical_authority": False,
                "identity_before": self.identity(terminal=False), "identity_after": identity,
                "retained_interval": self.interval(),
                "process": {"creation_filetime": identity["creation_filetime_before"],
                            "exit_filetime": identity["creation_filetime_before"] + 10000000,
                            "kernel_100ns": 10, "user_100ns": 20, "io": {"reads": 1, "read_bytes": 5},
                            "peak_working_set_bytes": 100, "peak_commit_bytes": 200},
                "elapsed_seconds": 1.1, "started_at": "2026-11-30T00:00:00Z",
                "finished_at": "2026-11-30T00:00:02Z",
                "job": {"scope": "DEDICATED_SUPERVISOR_AND_SUBSEQUENT_DESCENDANTS",
                        "job_handle_inherited": False, "breakaway_allowed": False, "kill_on_close": False,
                        "job_name": None, "supervisor_pid": 1023, "limit_flags": 0x308, "active_process_limit": 32},
                "final_job": {"job_member_pids": [1023], "job_peak_commit_bytes": 200},
                "sample_count": 2, "sample_interval_ms": 50,
                "min_physical_available": 4 * 1024**3, "min_commit_available": 5 * 1024**3,
                "min_disk_free": 3 * 1024**3, "disk_total_bytes": 10 * 1024**3,
                "sampled_peak_volume_used_bytes": 7 * 1024**3, "disk_scope": "sampled volume"}

    def guard(self, failed=()):
        import sys
        live = Path(installed.__file__).resolve().parents[2]
        source = json.loads((live / measurements.CURRENT_GUARD_ARCHIVE).read_bytes())
        source_ref = self.obj("work/session/private/guard-source.json", source)
        observer_raw = (live / measurements.CURRENT_GUARD_OBSERVER_ARCHIVE).read_bytes()
        observer_ref = self.raw("work/session/private/observer-source.json", observer_raw)
        original_ref = self.raw("tools/coordinator/runtime_observation.py",
                                (live / "tools/coordinator/runtime_observation.py").read_bytes())
        terminal_ref = self.raw("tools/coordinator/build_resource_native.py",
                                (live / "tools/coordinator/build_resource_native.py").read_bytes())
        floors = {"physical_available": 4 * 1024**3, "commit_available": 5 * 1024**3, "disk_free": 3 * 1024**3}
        resource_ref = self.obj("work/session/private/guard-resources.json",
                               {"schema": "MAIN_CANONICAL_RESOURCES_V1", "failure": None,
                                "post_verification_complete": True, "wall_kill_limit": None,
                                "sample_count": 2, "first": floors, "minimum": floors, "original_observer": original_ref,
                                "terminal_observer": terminal_ref})
        ids = ["test_private.Case.test_" + str(n).zfill(2) for n in range(15)]
        module_ref = self.raw("tools/coordinator/private_reader.py", b"VALUE = 1\n")
        selection = {"schema": "MAIN_CANONICAL_SELECTION_V2", "ids": ids, "function_ids": [], "method_count": 15,
                     "module_source_bindings": {"private_reader": module_ref}}
        selection_ref = self.obj("work/session/private/selection.json", selection)
        approval_ref = self.obj("work/session/private/guard-intent.json",
                               {"schema": "R141_CURRENT_GUARD_INTENT_V1", "source": source_ref, "observer": observer_ref, "selection": selection_ref})
        approval = self.event("R141_CURRENT_GUARDS_AUTHORIZED", approval_ref)
        origins = self.obj("work/session/private/origins.json",
                           [["private_reader", "private_reader", module_ref["path"], module_ref["bytes"], module_ref["sha256"], 1]])
        result = {"attempt": "01", "source_origins_sha256": origins["sha256"], "tests_run": 15, "actual_ids": ids,
                  "failures": list(failed), "errors": [], "skipped": [], "post_errors": [],
                  "rc": 1 if failed else 0, "verified_function_codes_before_and_after": 1,
                  "actual_module_aliases_before_after": [["test_private", "reader", "private_reader"]],
                  "bounded_sqlite_connections": 1, "sqlite_before_close_observations": 1,
                  "max_observed_sqlite_bytes": 4096, "max_sqlite_bytes": 1044480,
                  "native_processes": 0, "math_credit": False, "perf_credit": False}
        for key in ("production_db_guard_actual_refusal", "host_guard_actual_refusal", "private_write_guard_actual_refusal",
                    "utime_guard_actual_refusal", "extended_production_db_guard_actual_refusal",
                    "extended_private_write_guard_actual_refusal"):
            result[key] = True
        result_ref = self.obj("work/session/private/guard-result.json", result)
        stdout = self.raw("work/session/private/guard.stdout", b"")
        stderr = self.raw("work/session/private/guard.stderr", b"")
        command = {"schema": "MAIN_CANONICAL_ORIGINAL_WAIT_V1", "authorization": approval,
                   "observer_source": observer_ref, "observer_source_sha256": measurements.CURRENT_GUARD_OBSERVER_CODE_SHA256,
                   "failure": None, "resources": resource_ref,
                   "attempt": "01", "source": source_ref, "selection": selection_ref, "result": result_ref,
                   "origins": origins, "source_sha256": records.digest(source["source"].encode("utf-8")),
                   "arguments": [sys.executable, "-I", "-B", "-X", "utf8", "-c", source["source"], "01"],
                   "pid": 1024, "identity_before": self.identity(terminal=False), "identity_after": self.identity(),
                   "returncode": result["rc"], "started_at": "2026-11-29T00:00:00Z",
                   "finished_at": "2026-12-01T00:00:00Z", "stdout": stdout, "stderr": stderr}
        command["identity_after"]["terminal_exit_code"] = result["rc"]
        command["retained_interval"] = self.interval(returncode=result["rc"])
        command["installation"] = self.obj("work/session/private/attempt-install.json", {"private": True})
        command_ref = self.obj("work/session/private/guard-command.json", command)
        outcome = {"schema": "MAIN_CANONICAL_OUTCOME_V1", "selection": selection_ref,
                   "command_result": command_ref, "attempts": [result_ref],
                   "passed_distinct_methods": 15 - len(failed), "total_method_executions": 15,
                   "passing_repeats": 0, "guard_refusals_actual": True, "all_installed_bytes_still_exact": True,
                   "installation": self.obj("work/session/private/install.json", {"private": True}),
                   "actual_module_origins": origins, "stdout": stdout, "stderr": stderr}
        outcome_ref = self.obj("work/session/private/guard-outcome.json", outcome)
        report = self.obj("work/session/private/guard-report.json", {"authorization": approval, "outcome": outcome_ref})
        phase = self.event("R141_CURRENT_GUARDS_OBSERVED", report)
        return phase, {"code": {"private_reader.py": module_ref["sha256"],\
                               "runtime_observation.py": original_ref["sha256"],
                               "build_resource_native.py": terminal_ref["sha256"]}}, command, outcome


class CurrentEngineeringAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.f = CurrentEngineeringFixture(Path(self.temporary.name))
        self.addCleanup(self.f.close)

    def test_fresh_request_binds_real_main_event_task_and_private_output(self):
        f = self.f
        specification, prepared = measurements.current_measurement_request(f.inputs(), f.payload)
        self.assertEqual(prepared, f.prepared)
        self.assertEqual(specification["transaction_id"], "TX-NEW")
        f.db.execute("UPDATE events SET agent='worker'")
        with self.assertRaisesRegex(ValueError, "MAIN_OBSERVATION_REQUIRED"):
            measurements.current_measurement_request(f.inputs(), f.payload)
        f.db.execute("UPDATE events SET agent='main',run_id='wrong'")
        with self.assertRaisesRegex(ValueError, "CURRENT_AUTHORIZED_TASK_OUTPUT"):
            measurements.current_measurement_request(f.inputs(), f.payload)

    def test_request_refuses_prechecked_or_reused_transaction_and_changed_original(self):
        f = self.f
        (f.root / f.folder).mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "ALREADY_EXISTS"):
            measurements.current_measurement_request(f.inputs(), f.payload)
        (f.root / f.folder).rmdir()
        before = (f.root / f.prepared_ref["path"]).read_bytes()
        prepared_ref = f.obj(f.prepared_ref["path"], dict(f.prepared, l4_checked_inputs=f.checked))
        with self.assertRaisesRegex(ValueError, "CHANGED_EVIDENCE"):
            measurements.current_measurement_request(f.inputs(), f.payload)
        old_request = (f.root / f.request_ref["path"]).read_bytes()
        changed_request = f.obj(f.request_ref["path"], dict(f.request, prepared_transaction=prepared_ref))
        changed_authority = f.event(measurements.CURRENT_MEASURE_AUTH, changed_request)
        changed_payload = {"authorization_event": changed_authority["event_id"], "request": changed_request}
        with self.assertRaisesRegex(ValueError, "CURRENT_FRESH_SAME_L4_REQUIRED"):
            measurements.current_measurement_request(f.inputs(), changed_payload)
        (f.root / f.request_ref["path"]).write_bytes(old_request)
        (f.root / f.prepared_ref["path"]).write_bytes(before)
        f.db.execute("UPDATE meta SET value='{}'")
        with self.assertRaisesRegex(ValueError, "CURRENT_SQLITE_DECISION"):
            measurements.current_measurement_request(f.inputs(), f.payload)

    def test_terminal_certificate_requires_independent_sqlite_commit_decision(self):
        f = self.f
        tx, receipt = measurements.current_transaction(f.inputs(), f.original)
        self.assertEqual(tx["transaction_id"], receipt["transaction_id"])
        f.db.execute("DELETE FROM meta")
        with self.assertRaises(ValueError):
            measurements.current_transaction(f.inputs(), f.original)
        self.assertEqual(f.db.execute("SELECT count(*) FROM meta").fetchone()[0], 0)

    def test_measured_asset_scope_is_bound_without_replaying_mathematics(self):
        f = self.f
        tx = f.read(f.original["path"])
        selected, contract, certificate = measurements.current_selected_assets(f.inputs(), tx)
        self.assertEqual(set(selected["rows"]), {"A"})
        self.assertEqual((contract, certificate), (f.contract, f.certificate))
        other = {"asset_id": "B", "dependency_asset_ids": []}
        f.obj(records.CONTRACTS, {"schema": "PRIVATE_CONTRACTS", "assets": [f.contract, other]})
        raw = (f.root / records.REGISTRY).read_bytes()
        f.raw(records.REGISTRY, raw + records.canonical({"asset_id": "B", "acceptance": f.acceptance}) + b"\n")
        inputs = f.inputs()
        advanced, _, _ = measurements.current_selected_assets(inputs, tx)
        self.assertEqual(advanced["rows"], selected["rows"])
        self.assertNotIn(records.REGISTRY, inputs.files)
        tx["l4_checked_inputs"]["0"]["binding"]["assets"][0]["certificate_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "CURRENT_ENGINEERING_SCOPE_CHANGED"):
            measurements.current_selected_assets(f.inputs(), tx)

    def test_source_vector_rejects_real_changed_bytes_and_added_module(self):
        from unittest.mock import patch
        f = self.f
        f.raw("tools/coordinator/one.py", b"VALUE = 1\n")
        f.raw("tools/helper.py", b"VALUE = 2\n")
        f.raw("config/current.txt", b"fixed\n")
        f.raw("config/coordinator.toml", b'[scheduler]\nEXECUTION_MODE = "SINGLE"\n')
        with patch.object(records, "CURRENT_FIXED_SOURCES", ("config/current.txt", "config/coordinator.toml")):
            before = records.current_source_vector(f.root.resolve())
            records.check_current_source_vector(f.root.resolve(), before)
            f.raw("tools/coordinator/two.py", b"VALUE = 3\n")
            with self.assertRaisesRegex(ValueError, "CURRENT_SOURCE_SET_CHANGED"):
                records.check_current_source_vector(f.root.resolve(), before)
            (f.root / "tools/coordinator/two.py").unlink()
            f.raw("tools/coordinator/one.py", b"VALUE = 4\n")
            with self.assertRaisesRegex(ValueError, "CURRENT_IMPLEMENTATION_CHANGED"):
                records.check_current_source_vector(f.root.resolve(), before)

    def test_actual_loaded_producer_code_and_computed_constants_are_checked(self):
        from unittest.mock import patch
        live = Path(installed.__file__).resolve().parents[2]
        with installed._current_source_window(live):
            with patch.object(records, "current_profile_metrics", lambda *_: {}):
                with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_LOADED_CODE"):
                    records.current_producer_implementation(live)
            with patch.object(records._mode_policy, "performance_mode_policy", lambda raw: {}):
                with self.assertRaisesRegex(ValueError, "SCOPED_RUNTIME_READER_LOADED_CODE"):
                    records.current_producer_implementation(live)
            with patch.object(records, "_mode_policy", records):
                with self.assertRaisesRegex(ValueError, "CURRENT_MODE_POLICY_OWNER_IDENTITY"):
                    records.current_producer_implementation(live)
            with patch.object(records._original_process, "DWORD_MAX", 0):
                with self.assertRaisesRegex(ValueError, "CURRENT_PROCESS_CONSTANTS"):
                    records.current_producer_implementation(live)

    def test_original_wait_refuses_substituted_creation_and_nonterminal_process(self):
        observed = self.f.waited()
        result = measurements.current_original_wait(observed)
        self.assertEqual(result["process_io"]["read_bytes"], 5)
        bad = copy.deepcopy(observed)
        bad["identity_after"]["creation_filetime_before"] += 1
        with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_PROCESS_IDENTITY"):
            measurements.current_original_wait(bad)
        bad = copy.deepcopy(observed)
        bad["identity_after"] = self.f.identity(terminal=False)
        with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_PROCESS_IDENTITY"):
            measurements.current_original_wait(bad)

    def test_original_wait_requires_samples_resource_floors_and_empty_descendants(self):
        observed = self.f.waited()
        for key, value in (("sample_count", 0), ("min_commit_available", 4 * 1024**3 - 1),
                           ("min_physical_available", records.RESERVE - 1), ("min_disk_free", 2 * 1024**3 - 1)):
            bad = copy.deepcopy(observed)
            bad[key] = value
            with self.assertRaisesRegex(ValueError, "CURRENT_MEASURED_RESOURCE_FLOORS"):
                measurements.current_original_wait(bad)
        bad = copy.deepcopy(observed)
        bad["final_job"]["job_member_pids"].append(4096)
        with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_JOB_CLOSURE"):
            measurements.current_original_wait(bad)

    def test_profile_parser_uses_real_marshal_counts_and_refuses_malformed_counters(self):
        import marshal
        raw = {("private.py", 1, "cmd_transaction"): (1, 1, 0.2, 0.7, {}),
               ("private.py", 2, "_checked_acceptance_operation"): (2, 2, 0.3, 0.6, {}),
               ("~", 0, "<method 'update' of '_hashlib.HASH' objects>"): (4, 4, 0.1, 0.1, {})}
        result = records.current_profile_metrics(marshal.dumps(raw), self.f.root)
        self.assertEqual({x["name"]: x["calls"] for x in result["selected"]}["cmd_transaction"], 1)
        self.assertEqual(len(result["top_two_self"]), 2)
        raw[("private.py", 1, "cmd_transaction")] = (2, 1, 0.2, 0.7, {})
        with self.assertRaisesRegex(ValueError, "CURRENT_PROFILE_COUNTER"):
            records.current_profile_metrics(marshal.dumps(raw), self.f.root)
        with self.assertRaisesRegex(ValueError, "CURRENT_PROFILE_SHAPE"):
            records.current_profile_metrics(marshal.dumps([]), self.f.root)

    def test_fixed_transaction_command_keeps_script_lookup_and_never_accepts_script_input(self):
        import sys
        command = records.current_measure_command(self.f.root, "TX-PRIVATE", self.f.folder)
        self.assertEqual(command[:6], [sys.executable, "-E", "-s", "-B", "-X", "utf8"])
        self.assertNotIn("-I", command)
        self.assertIn(str(self.f.root / "tools/coordinator/coord.py"), command)
        self.assertEqual(command[-2:], ["--performance-profile", self.f.folder + "/transaction.prof"])
        with self.assertRaisesRegex(ValueError, "CURRENT_TRANSACTION_ID"):
            records.current_measure_command(self.f.root, "TX-X --help", self.f.folder)

    def test_actual_profile_wrapper_preserves_nonzero_and_systemexit(self):
        import main_cli
        import sys
        from types import SimpleNamespace
        from unittest.mock import patch
        f = self.f
        for index, status in enumerate((7, "exit")):
            folder = "work/session/private/profile-" + str(index)
            f.obj(folder + "/intent.json", {"specification": {"output": folder, "transaction_id": "TX-FAKE"},
                                            "producer": records.CURRENT_OBSERVATION_SCHEMA})
            f.obj(folder + "/sources.json", {})
            def handler(_args):
                if status == "exit":
                    raise SystemExit(31)
                return status
            args = SimpleNamespace(root=f.root, performance_profile=folder + "/transaction.prof",
                                   transaction_action="validate-apply", transaction_id="TX-FAKE", func=handler)
            with patch.object(main_cli, "cmd_transaction", handler),                  patch.object(sys, "pycache_prefix", str(f.root / folder / "empty-cache")),                  patch.object(main_cli, "_current_child_provenance", return_value={"private_fixture": True}):
                if status == "exit":
                    with self.assertRaises(SystemExit) as raised:
                        main_cli._profile_current_transaction(args)
                    self.assertEqual(raised.exception.code, 31)
                else:
                    self.assertEqual(main_cli._profile_current_transaction(args), 7)
            result = f.read(folder + "/child-result.json")
            self.assertEqual(result["returncode"], None if status == "exit" else 7)
            self.assertGreater((f.root / folder / "transaction.prof").stat().st_size, 0)
            self.assertTrue(result["same_provenance"])

    def test_retained_source_close_failure_cannot_create_completion(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        f = self.f
        @contextmanager
        def failed_close(_root):
            yield
            raise ValueError("actual private close failure")
        with (
            patch.object(installed, "_current_source_window", failed_close),
            patch.object(measurements, "produce_current_measurement", return_value={}),
            patch.object(records, "current_observation_file") as completion,
        ):
            with self.assertRaisesRegex(ValueError, "actual private close failure"):
                installed._publish_current_measurement(f.root, f.db, f.payload)
            completion.assert_not_called()
        self.assertFalse((f.root / f.folder / "measurement.json").exists())

    def test_exited_original_child_still_cleans_living_owned_descendants(self):
        import os
        from unittest.mock import patch
        f, actions = self.f, []
        source_vector = _mode_fixture_sources(f)
        original_policy = (f.root / "config/coordinator.toml").read_bytes()
        budget = {"MAX_PROCESSES": 32, "SAMPLE_INTERVAL_MS": 1}
        class Handle(int):
            closed = False
        class Process:
            returncode = 0
            pid = 1024
            def __init__(self, *args, **kwargs):
                self._handle = Handle(128)
            def wait(self, timeout=None):
                actions.append("wait")
                return 0
            def poll(self):
                return 0
        class Native:
            job = 1
            def host(self, root):
                return {"physical_available_bytes": 4 * 1024**3, "disk_free_bytes": 3 * 1024**3,
                        "committed_bytes": 1024, "commit_limit_bytes": 5 * 1024**3}
            def create_owner_job(self, chosen):
                return {"supervisor_pid": os.getpid()}
            def members(self, capacity):
                return [os.getpid()]
            def job_sample(self, capacity):
                return {"job_member_pids": [os.getpid()] if "stop-owned" in actions else [os.getpid(), 99999]}
            def stop_descendants(self, chosen):
                actions.append("stop-owned")
                return [99999]
            def close(self):
                actions.append("close-job")
        specification = dict(f.request, transaction_id="TX-NEW", authorization=f.payload, registry_before=f.ref(records.REGISTRY))
        terminal_raw = f.identity()
        terminal_raw.update(image_path=None, image_utf16_units=None,
                            failures=[{"operation": "QueryFullProcessImageNameW",
                                       "reason": "API_RETURNED_FAILURE", "winerror": 31}])
        with (patch.object(records._resource_native, "load_budget", return_value=budget),
              patch.object(records._resource_native, "WindowsNative", Native),
              patch.object(records._resource_native, "budget_reason", return_value=None),
              patch.object(records, "current_measure_command", return_value=["private-synthetic-command"]),
              patch.object(records.subprocess, "Popen", Process),
              patch.object(records, "current_original_identity", return_value=f.identity(terminal=False)),
              patch.object(records._original_process, "_native_query", return_value=terminal_raw),
              patch.object(records, "current_process_counters", return_value={})):
            with self.assertRaisesRegex(ValueError, "CURRENT_DESCENDANTS_NOT_QUIESCENT"):
                records.observe_current_transaction(f.root.resolve(), specification, source_vector)
        self.assertEqual((f.root / f.folder / "policy-before.toml").read_bytes(), original_policy)
        self.assertLess(actions.index("stop-owned"), actions.index("close-job"))
        observed = f.read(f.folder + "/original_wait.json")
        self.assertEqual(observed["actual_exit"], 0)
        self.assertEqual(observed["terminated_member_pids"], [99999])
        self.assertIn("CURRENT_DESCENDANTS_NOT_QUIESCENT", observed["failure"])
        self.assertEqual(observed["failure_job"]["job_member_pids"], [os.getpid()])
        self.assertEqual(observed["identity_after"], terminal_raw)
        self.assertEqual(observed["retained_interval"]["terminal_image_state"], "UNAVAILABLE_AFTER_TERMINATION_ERROR_31")
        complete = f.waited()
        complete["identity_after"] = copy.deepcopy(terminal_raw)
        complete["retained_interval"] = dict(observed["retained_interval"])
        self.assertEqual(measurements.current_original_wait(complete)["wall_seconds"], 1.1)
        self.assertEqual(complete["identity_after"], terminal_raw)
        with self.assertRaisesRegex(ValueError, "CURRENT_WAIT_FAILED"):
            measurements.current_original_wait(observed)

    def test_current_schema_uses_same_immediate_writer_cas_and_rolls_back(self):
        from unittest.mock import patch
        f = self.f
        payload = {"profile": measurements.CURRENT_PROFILE, "authorization_event": 1, "request": f.request_ref}
        value = {"schema": measurements.CURRENT_ISSUE_SCHEMA, "version": "v-current", "request": payload,
                 "files": {}, "selected_assets": {"rows": {}, "portfolio": f.ref(records.REGISTRY)}}
        visits = []
        def checked(root, conn, snapshot):
            visits.append(conn.in_transaction)
        with patch.object(installed, "evaluate", return_value=copy.deepcopy(value)),              patch.object(installed, "sealed_checkpoints", return_value={}),              patch.object(installed, "unchanged", side_effect=checked),              patch.object(installed, "validated_performance_authority", return_value={"event_id": 1}):
            event_id = installed.issue(f.root, f.db, payload)
            self.assertEqual(installed.issue(f.root, f.db, payload), event_id)
            with self.assertRaisesRegex(ValueError, "CONFLICTING_SAME_VERSION"):
                installed.issue(f.root, f.db, dict(payload, authorization_event=2))
        self.assertTrue(visits and all(visits))
        event = f.db.execute("SELECT payload FROM events WHERE event_id=?", (event_id,)).fetchone()
        self.assertEqual(json.loads(event[0])["kind"], measurements.CURRENT_ISSUE_SCHEMA)
        count = f.db.execute("SELECT count(*) FROM events WHERE event_type='PERF_ACCEPTED'").fetchone()[0]
        with patch.object(installed, "evaluate", return_value=dict(value, version="changed")),              patch.object(installed, "sealed_checkpoints", return_value={}),              patch.object(installed, "unchanged", side_effect=ValueError("actual writer drift")):
            with self.assertRaisesRegex(ValueError, "actual writer drift"):
                installed.issue(f.root, f.db, payload)
        self.assertFalse(f.db.in_transaction)
        self.assertEqual(f.db.execute("SELECT count(*) FROM events WHERE event_type='PERF_ACCEPTED'").fetchone()[0], count)
        with patch.object(installed, "context"):
            with self.assertRaisesRegex(ValueError, "CANONICAL_PROTECTED_PERFORMANCE_REQUEST"):
                installed.evaluate(f.root, f.db, {"authorization_event": 1, "request": f.request_ref})

    def test_current_guard_joins_frozen_real_producer_and_actual_private_rows(self):
        phase, vector, command, outcome = self.f.guard()
        result = installed.current_guard_evidence(self.f.inputs(), phase, vector)
        self.assertEqual(len(result["methods"]), 15)
        self.assertEqual(result["original_wait"], outcome["command_result"])
        self.assertEqual(command["source_sha256"], measurements.CURRENT_GUARD_SOURCE_SHA256)
        self.f.db.execute("UPDATE events SET agent='worker' WHERE event_id=?", (phase["event_id"],))
        with self.assertRaisesRegex(ValueError, "MAIN_OBSERVATION_REQUIRED"):
            installed.current_guard_evidence(self.f.inputs(), phase, vector)

    def test_guard_refuses_fake_source_wrong_exit_and_repurchase_of_pass(self):
        f = self.f
        phase, vector, command, outcome = f.guard()
        approval = command["authorization"]
        raw = (f.root / command["source"]["path"]).read_bytes()
        source = f.read(command["source"]["path"])
        source["source"] = "pass"
        f.obj(command["source"]["path"], source)
        with self.assertRaisesRegex(ValueError, "CHANGED_EVIDENCE"):
            installed.current_guard_evidence(f.inputs(), phase, vector)
        (f.root / command["source"]["path"]).write_bytes(raw)
        bad = copy.deepcopy(command)
        bad["identity_after"]["terminal_exit_code"] = 9
        bad_ref = f.obj("work/session/private/bad-command.json", bad)
        with self.assertRaisesRegex(ValueError, "CURRENT_CANONICAL_ORIGINAL_WAIT"):
            installed.current_guard_attempt(f.inputs(), bad_ref, approval, vector)
        bad = dict(command, failure="RESOURCE_FLOOR_RACE")
        bad_ref = f.obj("work/session/private/failed-observer-command.json", bad)
        with self.assertRaisesRegex(ValueError, "CURRENT_CANONICAL_OBSERVER_FAILED"):
            installed.current_guard_attempt(f.inputs(), bad_ref, approval, vector)
        second = copy.deepcopy(command)
        second["attempt"] = "02"
        second["arguments"] = list(command["arguments"][:-1]) + ["02"]
        for key in ("identity_before", "identity_after"):
            for creation_key in ("creation_filetime_before", "creation_filetime_after"):
                second[key][creation_key] += 10000000
        second["result"] = f.obj("work/session/private/second-result.json", dict(f.read(command["result"]["path"]), attempt="02"))
        second_ref = f.obj("work/session/private/second-command.json", second)
        bundle = f.obj("work/session/private/commands.json",
                       {"schema": "MAIN_CANONICAL_ORIGINAL_WAITS_V1", "attempts": [outcome["command_result"], second_ref]})
        outcome["command_result"] = bundle
        outcome["attempts"].append(second["result"])
        outcome["total_method_executions"] = 30
        report = f.obj("work/session/private/repeated-guard-report.json",
                       {"authorization": approval, "outcome": f.obj("work/session/private/repeated-outcome.json", outcome)})
        repeated = f.event("R141_CURRENT_GUARDS_OBSERVED", report)
        with self.assertRaisesRegex(ValueError, "CURRENT_NO_PAID_PASS_REPETITION"):
            installed.current_guard_evidence(f.inputs(), repeated, vector)

        original = b"class Case:\n    def setUp(self):\n        self.seed = 1\n    def test_ok(self):\n        return self.seed\n    def test_bad(self):\n        return 0\n"
        rel = "tools/coordinator/test_archive_scope.py"
        f.raw(rel, original.replace(b"return 0", b"return 1"))
        records.current_test_archive(f.root.resolve(), "test_archive_scope", rel, original,
                                     {"test_archive_scope.Case.test_bad"})
        f.raw(rel, original.replace(b"self.seed = 1", b"self.seed = 2"))
        with self.assertRaisesRegex(ValueError, "CURRENT_PASSED_TEST_OR_FIXTURE_CHANGED"):
            records.current_test_archive(f.root.resolve(), "test_archive_scope", rel, original,
                                         {"test_archive_scope.Case.test_bad"})

    def test_same_paid_native_metrics_keep_original_false_qualification_flags(self):
        f = self.f
        creation = 134404704000000000
        native = f.obj("work/session/private/native-wait.json",
                       {"pid": 20, "creation_filetime_100ns": creation, "actual_child_exit_code": 0,
                        "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT"})
        wait = f.obj("work/session/private/wait.json",
                     {"child_pid": 20, "creation_filetime_100ns": creation, "actual_child_exit_code": 0,
                      "basis": "ORIGINAL_CREATEPROCESS_HANDLE_WAIT", "native_wait": native})
        terminal = f.obj("work/session/private/terminal.json",
                         {"original_wait": wait, "actual_child_exit_code": 0, "verified_empty": True,
                          "final_job_state": {"empty": True, "member_pids": [],
                          "accounting": {"ActiveProcesses": 0, "TotalTerminatedProcesses": 0,
                                         "TotalKernelTime": 10, "TotalUserTime": 20}}})
        metadata = f.obj("work/session/private/metadata.json",
                         {"owned_job": {"terminal": terminal}, "original_wait": wait, "child_pid": 20,
                          "child_creation_identity": {"creation_filetime_100ns": creation},
                          "child_returncode": 0, "child_exit_observed_after_utc": "2026-11-30T00:00:01Z",
                          "runtime_qualified": False, "baseline_qualified": False})
        source = f.obj("work/session/private/producer-data.json",
                       {"observation": {"verified_metadata": metadata},
                        "build": {"build_id": "B-private", "exit_code": 0, "state": "DONE"}})
        snapshot = f.obj("work/session/private/producer.json",
                         {"producer_data": source, "producer_build_id": "B-private"})
        event_id = f.db.execute("INSERT INTO events(ts,event_type,agent,build_id,payload) "
                                "VALUES('2026-11-30T00:00:02Z','BUILD_PASS','main','B-private','{}')").lastrowid
        row = dict(f.db.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone())
        producer = {"module": "M", "build_id": "B-private", "producer_snapshot": snapshot, "original_wait": wait,
                    "event": {"event_id": event_id, "row_sha256": records.digest(records.canonical(row))},
                    "resource_observation": {"binding": f.obj("work/session/private/resources.json", {"sample_count": 2}),
                                             "owned_descendants_quiescent": True, "peaks": {"job_peak_commit_bytes": 123}}}
        environment = f.obj("work/session/private/environment.json",
                            {"environment": {"lineage": {"current_local_producers": {"M": producer}}}})
        signed = f.obj("work/session/private/native-acceptance.json", {"environment_evidence": environment})
        contract = {"artifact_generation": {"declaration_origins": {"M.f": "M"},
                    "producer_modules": {"M": {"build_id": "B-private", "producer_snapshot": snapshot}}}}
        result = measurements.current_native_cost(f.inputs(), contract, {"acceptance": signed})
        self.assertFalse(result["new_native_execution"])
        self.assertFalse(result["preserved_runtime_qualified"])
        self.assertFalse(result["preserved_baseline_qualified"])
        self.assertEqual(result["observed_original_process_interval_seconds"], 1.0)
        self.assertEqual(result["original_job_cpu_seconds"], 0.000003)
        f.db.execute("UPDATE events SET build_id='other' WHERE event_id=?", (event_id,))
        with self.assertRaisesRegex(ValueError, "CURRENT_PAID_NATIVE_ORIGINAL_WAIT"):
            measurements.current_native_cost(f.inputs(), contract, {"acceptance": signed})



class CurrentTerminalIdentityTests(unittest.TestCase):
    @staticmethod
    def evidence():
        return (CurrentEngineeringFixture.identity(terminal=False),
                CurrentEngineeringFixture.identity(),
                CurrentEngineeringFixture.interval())

    def test_terminal_raw_31_is_preserved_and_incomplete_native_facts_refused(self):
        import sys
        native = records._resource_native
        before, after, ownership = self.evidence()
        after.update(image_path=None, image_utf16_units=None,
                     failures=[{"operation": "QueryFullProcessImageNameW",
                                "reason": "API_RETURNED_FAILURE", "winerror": 31}])
        ownership["terminal_image_state"] = "UNAVAILABLE_AFTER_TERMINATION_ERROR_31"
        saved = copy.deepcopy(after)
        self.assertEqual(native.validate_current_terminal_identity(
            before, after, ownership, pid=1024, returncode=0, image=sys.executable),
            "UNAVAILABLE_AFTER_TERMINATION_ERROR_31")
        self.assertEqual(after, saved)
        self.assertTrue(records._original_process._validate_observation(dict(after), 1024))
        for key in ("image_path", "image_utf16_units", "wait_result"):
            malformed = copy.deepcopy(after)
            del malformed[key]
            with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_NATIVE_FIELDS_OR_CALLS"):
                native.validate_current_terminal_identity(
                    before, malformed, ownership, pid=1024, returncode=0, image=sys.executable)
        malformed = copy.deepcopy(after)
        malformed["api_calls"].remove("GetExitCodeProcess")
        with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_NATIVE_FIELDS_OR_CALLS"):
            native.validate_current_terminal_identity(
                before, malformed, ownership, pid=1024, returncode=0, image=sys.executable)
        for diagnostic in (0, 5):
            malformed = copy.deepcopy(after)
            malformed["failures"][0]["winerror"] = diagnostic
            with self.assertRaisesRegex(ValueError, "CURRENT_TERMINAL_NATIVE_QUERY_FAILED"):
                native.validate_current_terminal_identity(
                    before, malformed, ownership, pid=1024, returncode=0, image=sys.executable)
        malformed = copy.deepcopy(after)
        malformed["failures"].append({"operation": "GetProcessTimes", "reason": "API_RETURNED_FAILURE", "winerror": 31})
        with self.assertRaisesRegex(ValueError, "CURRENT_TERMINAL_NATIVE_QUERY_FAILED"):
            native.validate_current_terminal_identity(
                before, malformed, ownership, pid=1024, returncode=0, image=sys.executable)
        with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_INTERVAL_FIELDS"):
            native.validate_current_terminal_identity(
                before, after, {}, pid=1024, returncode=0, image=sys.executable)

    def test_terminal_rejects_replaced_closed_or_rebound_original_handle(self):
        from unittest.mock import patch
        native = records._resource_native
        before, after, _ = self.evidence()
        class Handle(int):
            closed = False
        class Process:
            pid = 1024
            returncode = 0
            def __init__(self):
                self._handle = Handle(128)
        proc = Process()
        handle = proc._handle
        with patch.object(native.subprocess, "Popen", Process):
            value = native.capture_current_terminal_identity(proc, handle, 128, 1024, before, after, 0)
            self.assertTrue(value["same_handle_object"])
            self.assertEqual(value["terminal_image_state"], "OBSERVED")
            proc._handle = Handle(128)
            with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_HANDLE_OR_WAIT_CHANGED"):
                native.capture_current_terminal_identity(proc, handle, 128, 1024, before, after, 0)
            proc._handle = handle
            handle.closed = True
            with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_HANDLE_OR_WAIT_CHANGED"):
                native.capture_current_terminal_identity(proc, handle, 128, 1024, before, after, 0)
            handle.closed = False
            with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_HANDLE_OR_WAIT_CHANGED"):
                native.capture_current_terminal_identity(proc, handle, 129, 1024, before, after, 0)
            proc.pid = 1025
            with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_HANDLE_OR_WAIT_CHANGED"):
                native.capture_current_terminal_identity(proc, handle, 128, 1024, before, after, 0)
            proc.pid = 1024
            proc.returncode = None
            with self.assertRaisesRegex(ValueError, "CURRENT_ORIGINAL_HANDLE_OR_WAIT_CHANGED"):
                native.capture_current_terminal_identity(proc, handle, 128, 1024, before, after, 0)
            with self.assertRaisesRegex(ValueError, "CURRENT_ACTUAL_ORIGINAL_POPEN_REQUIRED"):
                native.capture_current_terminal_identity(object(), handle, 128, 1024, before, after, 0)

    def test_terminal_rejects_creation_image_or_actual_wait_substitution(self):
        import sys
        native = records._resource_native
        before, after, ownership = self.evidence()
        for key, changed in (("pid_after", 1025),
                             ("creation_filetime_after", after["creation_filetime_after"] + 1),
                             ("wait_result", 0x102), ("terminal_exit_code", 9)):
            malformed = dict(after, **{key: changed})
            with self.assertRaisesRegex(ValueError, "CURRENT_TERMINAL_PID_CREATION_OR_EXIT_CHANGED"):
                native.validate_current_terminal_identity(
                    before, malformed, ownership, pid=1024, returncode=0, image=sys.executable)
        malformed = dict(after, image_path=after["image_path"] + ".other")
        malformed["image_utf16_units"] = len(malformed["image_path"].encode("utf-16-le")) // 2
        with self.assertRaisesRegex(ValueError, "CURRENT_TERMINAL_IMAGE_CHANGED"):
            native.validate_current_terminal_identity(
                before, malformed, ownership, pid=1024, returncode=0, image=sys.executable)
        already_exited = dict(before, wait_result=0, terminal_exit_code=0)
        with self.assertRaisesRegex(ValueError, "CURRENT_LIVE_ORIGINAL_IMAGE_REQUIRED"):
            native.validate_current_terminal_identity(
                already_exited, after, ownership, pid=1024, returncode=0, image=sys.executable)
        altered_state = dict(ownership, terminal_image_state="UNAVAILABLE_AFTER_TERMINATION_ERROR_31")
        with self.assertRaisesRegex(ValueError, "CURRENT_TERMINAL_IMAGE_STATE_CHANGED"):
            native.validate_current_terminal_identity(
                before, after, altered_state, pid=1024, returncode=0, image=sys.executable)


def _mode_fixture_sources(f, mode="SINGLE"):
    """Real private source/config bytes, never imported or substituted as readers."""
    raw = (b"[scheduler]\nEXECUTION_MODE = \"" + mode.encode("ascii") +
           b"\"\nMAX_ACTIVE_WORKERS = 3\nLAKE_MAX_CAPACITY = 1\n"
           b"[resources]\nPHYSICAL_FREE_GIB = 3\n"
           b"[mathematics]\nMATH_ADVANCE = false\n")
    for path in records.CURRENT_FIXED_SOURCES:
        f.raw(path, raw if path == "config/coordinator.toml" else b"private fixed source\n")
    f.raw("tools/coordinator/private_reader.py", b"PRIVATE_VALUE = 1\n")
    f.raw("tools/coordinator/scoped_paid_windows_change_bindings_r12.py", b"PRIVATE_READER = 1\n")
    return records.current_source_vector(f.root.resolve())


class CurrentEngineeringModeTests(unittest.TestCase):
    """Real current consumer, files, SQL and assets; an already-issued synthetic record.

    The sole reader seam is the installed-root/code identity window: private roots
    keep its real PathScope, while the separate existing loaded-code test exercises
    the real installed window. No native producer or issuer success is simulated.
    """
    def setUp(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.f = CurrentEngineeringFixture(Path(self.temporary.name).resolve())
        self.addCleanup(self.f.close)
        self.serial = 0
        self.window_entries = 0
        self.window_exits = 0

        @contextmanager
        def private_source_window(root):
            self.assertEqual(Path(root).resolve(), self.f.root)
            self.window_entries += 1
            with installed._current_planning._planning_scope():
                try:
                    yield
                finally:
                    self.window_exits += 1

        self.window_patch = patch.object(installed, "_current_source_window", private_source_window)
        self.window_patch.start()
        self.addCleanup(self.window_patch.stop)
        self._seed()

    def _seed(self, mode="SINGLE", vector_changes=None, schema=None):
        f = self.f
        vector = _mode_fixture_sources(f, mode)
        if schema is not None:
            vector = records.current_source_vector(f.root, schema=schema)
        if vector_changes is not None:
            vector = copy.deepcopy(vector)
            for key, value in vector_changes.items():
                vector[key] = copy.deepcopy(value)
        self.serial += 1
        folder = "work/session/private/mode-authority-" + str(self.serial)
        self.before_raw = (f.root / "config/coordinator.toml").read_bytes()
        self.policy_ref = f.raw(folder + "/policy-before.toml", self.before_raw)
        self.source_ref = f.obj(folder + "/sources.json", vector)
        resource = f.obj(folder + "/resources.json", {"reserve_bytes": 3 * 1024**3,
                                                     "max_processes": 32, "failure": None})
        observation = {"schema": records.CURRENT_OBSERVATION_SCHEMA, "mathematical_authority": False,
                       "files": {"sources.json": self.source_ref, "policy-before.toml": self.policy_ref,
                                 "resources.json": resource}}
        measured = f.event(measurements.CURRENT_OBSERVATION_KIND, f.obj(folder + "/measurement.json", observation))
        guarded = f.event("R141_CURRENT_GUARDS_OBSERVED", f.obj(folder + "/guards.json", {"synthetic": True}))
        request = {"schema": measurements.CURRENT_ISSUE_SCHEMA, "measurement": measured, "guards": guarded}
        request_ref = f.obj(folder + "/issue-request.json", request)
        authorization = f.event(measurements.CURRENT_ISSUE_AUTH, request_ref)
        payload = {"profile": measurements.CURRENT_PROFILE, "authorization_event": authorization["event_id"],
                   "request": request_ref}
        captured = f.inputs()
        captured.commitment(authorization["event_id"], measurements.CURRENT_ISSUE_AUTH, request_ref)
        captured.commitment(measured["event_id"], measurements.CURRENT_OBSERVATION_KIND, measured["evidence"])
        captured.commitment(guarded["event_id"], "R141_CURRENT_GUARDS_OBSERVED", guarded["evidence"])
        captured.bound(self.source_ref)
        captured.raw(self.policy_ref["path"], self.policy_ref)
        captured.bound(resource)
        for name in records.CURRENT_FIXED_SOURCES:
            captured.raw(name)
        captured.raw("tools/coordinator/scoped_paid_windows_change_bindings_r12.py")
        selected, contract, certificate = measurements.current_selected_assets(captured, f.read(f.original["path"]))
        self.assertEqual(contract, f.contract)
        self.assertEqual(certificate, f.certificate)
        body = {"schema": measurements.CURRENT_ISSUE_SCHEMA, "issuer_project": str(f.root),
                "stage": "P02_MATH_ONLY", "mathematical_authority": False, "request": payload,
                "files": copy.deepcopy(captured.files), "rows": copy.deepcopy(captured.rows), "checkpoints": {},
                "current_sources": self.source_ref, "selected_assets": selected,
                "conditional_certificate": certificate, "comparison": {"measured_mode": mode, "wall_seconds": 1.25}}
        if vector["schema"] == records.CURRENT_SOURCE_SCHEMA:
            body["current_policy"] = self.policy_ref
        body["version"] = records.digest(records.canonical({"schema": request["schema"], "sources": vector,
                                                           "assets": selected["rows"]}))
        self._seal(body)
        self.vector = copy.deepcopy(vector)
        self.issue_request = copy.deepcopy(request)
        self.resource_ref = resource
        self.frozen_body = records.canonical(body)
        self.frozen_event = f.db.execute("SELECT payload FROM events WHERE event_id=?",
                                        (self.envelope["event_id"],)).fetchone()[0]
        self.assertLess(f.db.execute("PRAGMA page_count").fetchone()[0] *
                        f.db.execute("PRAGMA page_size").fetchone()[0], 1024**2)

    def _seal(self, body):
        body = copy.deepcopy(body)
        checksum = records.digest(records.canonical(body))
        event = {"kind": body["schema"], "evidence_sha256": checksum,
                 "request": body["request"], "version": body["version"]}
        row = self.f.db.execute("INSERT INTO events(ts,event_type,agent,payload) VALUES"
                                "('2026-11-30T00:00:00Z','PERF_ACCEPTED','main',?)",
                                (records.canonical(event).decode(),))
        self.envelope = {"event_id": row.lastrowid, "verified": body}
        self.f.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",
                          (installed.AUTHORITY, records.canonical(self.envelope).decode()))

    def _consume(self):
        stored = self.f.db.execute("SELECT value FROM meta WHERE key=?", (installed.AUTHORITY,)).fetchone()[0]
        return installed.current_authority(self.f.root, self.f.db, json.loads(stored))

    def _valid(self):
        before = self.window_entries
        got = self._consume()
        body = self.envelope["verified"]
        self.assertEqual(got, {"event_id": self.envelope["event_id"],
                               "evidence_sha256": records.digest(records.canonical(body))})
        expected = 1 if self.vector["schema"] == records.CURRENT_SOURCE_SCHEMA else 0
        self.assertEqual(self.window_entries - before, expected)
        self.assertEqual(self.window_entries, self.window_exits)
        return got

    def _refused(self, pattern=None):
        manager = self.assertRaisesRegex(ValueError, pattern) if pattern else self.assertRaises((ValueError, OSError))
        with manager:
            self._consume()
        self.assertEqual(self.window_entries, self.window_exits)

    def _changed_file_refuses(self, path, replacement, pattern=None):
        self._valid()
        full = self.f.root / path
        original = full.read_bytes()
        try:
            full.write_bytes(replacement)
            self._refused(pattern)
        finally:
            full.write_bytes(original)
        self._valid()

    def _mode(self, mode):
        self.f.raw("config/coordinator.toml",
                   self.before_raw.replace(b'"' + self.vector["policy"]["mode"].encode() + b'"',
                                           b'"' + mode.encode() + b'"', 1))

    def test_mode_pair_preserves_original_event_vector_and_measurement(self):
        for measured in ("SINGLE", "THUNDER"):
            with self.subTest(measured=measured):
                self._seed(measured)
                original = copy.deepcopy(self.envelope)
                raw_vector = (self.f.root / self.source_ref["path"]).read_bytes()
                first = self._valid()
                for current in ("SINGLE", "THUNDER", measured):
                    self._mode(current)
                    self.assertEqual(self._valid(), first)
                    self.assertEqual(self.envelope, original)
                    self.assertEqual((self.f.root / self.policy_ref["path"]).read_bytes(), self.before_raw)
                    self.assertEqual((self.f.root / self.source_ref["path"]).read_bytes(), raw_vector)
                    self.assertEqual(records.canonical(self.envelope["verified"]), self.frozen_body)
                    self.assertEqual(self.f.db.execute("SELECT payload FROM events WHERE event_id=?",
                                     (original["event_id"],)).fetchone()[0], self.frozen_event)
                    self.assertEqual(self.envelope["verified"]["comparison"],
                                     {"measured_mode": measured, "wall_seconds": 1.25})

    def test_mode_pair_refuses_other_raw_byte_changes(self):
        self._mode("THUNDER")
        raw = (self.f.root / "config/coordinator.toml").read_bytes()
        variants = (raw + b"# extra policy text\n", raw.replace(b" = ", b"= "),
                    raw.replace(b"\n", b"\r\n"), raw.replace(b'"THUNDER"', b"'THUNDER'"),
                    b"\xef\xbb\xbf" + raw)
        for changed in variants:
            with self.subTest(raw_sha=records.digest(changed)):
                self._changed_file_refuses("config/coordinator.toml", changed)

    def test_mode_pair_refuses_resource_and_privilege_policy_changes(self):
        self._mode("THUNDER")
        raw = (self.f.root / "config/coordinator.toml").read_bytes()
        for old, new in ((b"MAX_ACTIVE_WORKERS = 3", b"MAX_ACTIVE_WORKERS = 4"),
                         (b"LAKE_MAX_CAPACITY = 1", b"LAKE_MAX_CAPACITY = 2"),
                         (b"PHYSICAL_FREE_GIB = 3", b"PHYSICAL_FREE_GIB = 2"),
                         (b"MATH_ADVANCE = false", b"MATH_ADVANCE = true")):
            with self.subTest(policy=old):
                self._changed_file_refuses("config/coordinator.toml", raw.replace(old, new))

    def test_ambiguous_missing_alias_and_unknown_modes_are_rejected(self):
        raw = self.before_raw
        variants = (
            raw.replace(b'EXECUTION_MODE = "SINGLE"\n', b""),
            raw.replace(b'"SINGLE"', b'"AUTO"'),
            raw.replace(b'"SINGLE"', b'"single"'),
            raw.replace(b'"SINGLE"', b"3"),
            raw.replace(b'"SINGLE"', b'" SINGLE "'),
            raw.replace(b"EXECUTION_MODE", b"execution_mode"),
            raw.replace(b"EXECUTION_MODE", b'"EXECUTION_MODE"'),
            raw.replace(b"[scheduler]", b'["scheduler"]'),
            raw.replace(b"[scheduler]", b"[Scheduler]"),
            raw.replace(b'[scheduler]\nEXECUTION_MODE = "SINGLE"', b'scheduler.EXECUTION_MODE = "SINGLE"\n[scheduler]'),
            raw.replace(b'EXECUTION_MODE = "SINGLE"', b'EXECUTION_MODE = "SINGLE"\nEXECUTION_MODE = "SINGLE"'),
            raw + b'[other]\nEXECUTION_MODE = "SINGLE"\n',
            raw + b'[other]\nexecution_mode = "SINGLE"\n',
        )
        for changed in variants:
            with self.subTest(raw_sha=records.digest(changed)):
                with self.assertRaises(ValueError):
                    records._mode_policy.performance_mode_policy(changed)
                self._changed_file_refuses("config/coordinator.toml", changed)

    def test_original_policy_archive_is_required_exact_and_bound(self):
        self._mode("THUNDER")
        full = self.f.root / self.policy_ref["path"]
        original = full.read_bytes()
        self._valid()
        try:
            full.unlink()
            self._refused()
        finally:
            full.write_bytes(original)
        self._valid()
        self._changed_file_refuses(self.policy_ref["path"], original + b"\n")
        saved = copy.deepcopy(self.envelope)
        for reference in (dict(self.policy_ref, path="work/session/private/other-policy.toml"),
                          dict(self.policy_ref, sha256="0" * 64),
                          dict(self.policy_ref, bytes=self.policy_ref["bytes"] + 1)):
            with self.subTest(reference=reference):
                body = copy.deepcopy(saved["verified"])
                body["current_policy"] = reference
                self._seal(body)
                self._refused()
        self._seal(saved["verified"])
        self._valid()

    def test_forged_mode_descriptor_cannot_be_resealed_as_current(self):
        self._valid()
        original = copy.deepcopy(self.vector["policy"])
        variants = (dict(original, mode="THUNDER"), dict(original, bytes=original["bytes"] + 1),
                    dict(original, sha256="0" * 64), dict(original, path="config/other.toml"),
                    dict(original, mode_sha256=dict(original["mode_sha256"], THUNDER="0" * 64)))
        for descriptor in variants:
            with self.subTest(descriptor=descriptor):
                self._seed(vector_changes={"policy": descriptor})
                self._refused("CURRENT_MEASURED_POLICY_CHANGED")
        self._seed()
        self._valid()

    def test_mode_pair_refuses_source_bytes_and_membership_drift(self):
        self._mode("THUNDER")
        for path in ("tools/coordinator/private_reader.py", "tools/check_coordinator_boundaries.py"):
            self._changed_file_refuses(path, b"PRIVATE_CHANGED = 2\n", "CURRENT_IMPLEMENTATION_CHANGED")
        for path in ("tools/coordinator/added.py", "tools/new_checker.py"):
            with self.subTest(added=path):
                self._valid()
                try:
                    self.f.raw(path, b"ADDED = 1\n")
                    self._refused()
                finally:
                    (self.f.root / path).unlink()
                self._valid()
        path = self.f.root / "tools/coordinator/private_reader.py"
        raw = path.read_bytes()
        try:
            path.unlink()
            self._refused("CURRENT_SOURCE_SET_CHANGED")
        finally:
            path.write_bytes(raw)
        self._valid()

    def test_mode_pair_refuses_fixed_toolchain_and_resource_record_drift(self):
        self._mode("THUNDER")
        for path in ("lean-toolchain", "lakefile.toml", "lake-manifest.json",
                     "docs/requirements/USER_REQUIREMENTS.md",
                     "docs/design-docs/lean-certification-minimal-contract.md"):
            with self.subTest(path=path):
                self._changed_file_refuses(path, b"changed fixed authority\n", "CURRENT_IMPLEMENTATION_CHANGED")
        self._changed_file_refuses(self.resource_ref["path"],
                                   records.canonical({"reserve_bytes": 0, "max_processes": 64, "failure": None}) + b"\n",
                                   "CHANGED_EVIDENCE")

    def test_mode_pair_refuses_selected_asset_parent_and_certificate_drift(self):
        self._mode("THUNDER")
        portfolio = self.f.read(records.CONTRACTS)
        changed = copy.deepcopy(portfolio)
        changed["assets"][0]["dependency_asset_ids"] = ["UNMEASURED_PARENT"]
        self._changed_file_refuses(records.CONTRACTS, records.canonical(changed) + b"\n",
                                   "SELECTED_ASSET_CONTRACT_OR_PARENT_CHANGED")
        changed = copy.deepcopy(portfolio)
        changed["assets"] = []
        self._changed_file_refuses(records.CONTRACTS, records.canonical(changed) + b"\n",
                                   "SELECTED_ASSET_CONTRACT_OR_PARENT_CHANGED")
        certificate = dict(self.f.certificate, profile="UNAPPROVED")
        self._changed_file_refuses(records.REGISTRY, records.canonical(certificate) + b"\n",
                                   "CONDITIONAL_CERTIFICATE_OR_DEPENDENCY_CHANGED")
        self._changed_file_refuses(self.f.acceptance["path"], b'{"asset_id":"OTHER"}\n', "CHANGED_EVIDENCE")

    def test_mode_pair_refuses_forged_performance_event_and_issuer_scope(self):
        self._mode("THUNDER")
        eid = self.envelope["event_id"]
        row = dict(self.f.db.execute("SELECT * FROM events WHERE event_id=?", (eid,)).fetchone())
        for column, value in (("event_type", "PROGRESS"), ("agent", "worker"),
                              ("task_id", "FORGED"), ("run_id", "FORGED"),
                              ("build_id", "FORGED"), ("object_id", "FORGED"), ("payload", "{}")):
            with self.subTest(column=column):
                self._valid()
                try:
                    self.f.db.execute("UPDATE events SET " + column + "=? WHERE event_id=?", (value, eid))
                    self._refused("CURRENT_UNBOUND_PERFORMANCE_EVENT")
                finally:
                    self.f.db.execute("UPDATE events SET " + column + "=? WHERE event_id=?", (row[column], eid))
                self._valid()
        saved = copy.deepcopy(self.envelope["verified"])
        for key, value in (("issuer_project", str(self.f.root / "other")), ("stage", "P03_NATIVE"),
                           ("mathematical_authority", True)):
            with self.subTest(key=key):
                body = copy.deepcopy(saved)
                body[key] = value
                self._seal(body)
                self._refused("CURRENT_ENGINEERING_AUTHORITY_SCOPE")
        self._seal(saved)
        self._valid()

    def test_mode_pair_refuses_phase_identity_request_and_sql_drift(self):
        self._mode("THUNDER")
        for phase in ("measurement", "guards"):
            eid = self.issue_request[phase]["event_id"]
            row = dict(self.f.db.execute("SELECT * FROM events WHERE event_id=?", (eid,)).fetchone())
            for column, value in (("agent", "worker"), ("payload", "{}"), ("event_type", "PERF_ACCEPTED"),
                                  ("ts", "2026-12-30T00:00:00Z")):
                with self.subTest(phase=phase, column=column):
                    self._valid()
                    try:
                        self.f.db.execute("UPDATE events SET " + column + "=? WHERE event_id=?", (value, eid))
                        self._refused()
                    finally:
                        self.f.db.execute("UPDATE events SET " + column + "=? WHERE event_id=?", (row[column], eid))
                    self._valid()
        request_path = self.envelope["verified"]["request"]["request"]["path"]
        request = self.f.read(request_path)
        request["measurement"]["event_id"] = self.envelope["verified"]["request"]["authorization_event"] + 1
        self._changed_file_refuses(request_path, records.canonical(request) + b"\n", "CHANGED_EVIDENCE")
        saved = copy.deepcopy(self.envelope["verified"])
        body = copy.deepcopy(saved)
        body["request"]["authorization_event"] = self.issue_request["measurement"]["event_id"]
        self._seal(body)
        self._refused("MAIN_OBSERVATION_REQUIRED")
        self._seal(saved)
        self._valid()
        # Rebind the request and its real Main authorization row, but put the
        # measurement after that authorization: only chronology is now wrong.
        original_request = (self.f.root / request_path).read_bytes()
        authorization = saved["request"]["authorization_event"]
        original_payload = self.f.db.execute("SELECT payload FROM events WHERE event_id=?",
                                             (authorization,)).fetchone()[0]
        try:
            late = self.f.event(measurements.CURRENT_OBSERVATION_KIND,
                                self.issue_request["measurement"]["evidence"])
            changed = self.f.read(request_path)
            changed["measurement"] = late
            reference = self.f.obj(request_path, changed)
            self.f.db.execute("UPDATE events SET payload=? WHERE event_id=?",
                              (records.canonical({"kind": measurements.CURRENT_ISSUE_AUTH,
                                                  "evidence": reference}).decode(), authorization))
            body = copy.deepcopy(saved)
            body["request"]["request"] = reference
            body["files"][request_path] = reference
            refreshed = self.f.inputs()
            refreshed.query("SELECT * FROM events WHERE event_id=?", (authorization,))
            body["rows"].update(refreshed.rows)
            self._seal(body)
            self._refused("CURRENT_PHASE_CHANGED")
        finally:
            (self.f.root / request_path).write_bytes(original_request)
            self.f.db.execute("UPDATE events SET payload=? WHERE event_id=?", (original_payload, authorization))
            self._seal(saved)
        self._valid()

    def test_each_call_rechecks_bad_b_then_restored_a_without_return_cache(self):
        self._mode("THUNDER")
        first = self._valid()
        first["evidence_sha256"] = "0" * 64
        first["event_id"] = -1
        self.assertNotEqual(self._valid(), first)
        original = (self.f.root / "tools/coordinator/private_reader.py").read_bytes()
        for _ in range(2):
            self._changed_file_refuses("tools/coordinator/private_reader.py", original + b"BAD = 1\n")
        self._mode("SINGLE")
        self._valid()
        self._mode("THUNDER")
        self._valid()
        # A close failure cannot return authority from inside the protected read.
        from contextlib import contextmanager
        from unittest.mock import patch
        original_window = installed._current_source_window

        @contextmanager
        def closing_failure(root):
            with original_window(root):
                yield
            raise ValueError("PRIVATE_SOURCE_CLOSE_FAILURE")

        with patch.object(installed, "_current_source_window", closing_failure):
            self._refused("PRIVATE_SOURCE_CLOSE_FAILURE")
        self._valid()

    def test_legacy_and_measurement_raw_gates_do_not_inherit_mode_permission(self):
        self._valid()
        original = copy.deepcopy(self.vector)
        self._mode("THUNDER")
        with self.assertRaisesRegex(ValueError, "CURRENT_IMPLEMENTATION_CHANGED"):
            records.check_current_source_vector(self.f.root, original)
        records.check_current_source_vector(self.f.root, original, policy_before=self.before_raw)
        with self.assertRaisesRegex(ValueError, "CHANGED_EVIDENCE"):
            self.f.inputs().raw("config/coordinator.toml",
                                self.envelope["verified"]["files"]["config/coordinator.toml"])
        self._seed(schema=records.CURRENT_SOURCE_SCHEMA_V1)
        self._valid()
        before = copy.deepcopy(self.envelope["verified"])
        raw = self.before_raw.replace(b'"SINGLE"', b'"THUNDER"', 1)
        self.f.raw("config/coordinator.toml", raw)
        self._refused("CURRENT_IMPLEMENTATION_CHANGED")
        with self.assertRaisesRegex(ValueError, "CURRENT_LEGACY_POLICY_RAW_REQUIRED"):
            records.check_current_source_vector(self.f.root, self.vector, policy_before=self.before_raw)
        legacy = dict(before, schema=installed.SCHEMA)
        with self.assertRaisesRegex(ValueError, "CHANGED_EVIDENCE"):
            installed.unchanged(self.f.root, self.f.db, legacy)
        self.f.raw("config/coordinator.toml", self.before_raw)
        self._valid()


if __name__ == "__main__":
    unittest.main()


class CurrentGuardOutputTests(unittest.TestCase):
    """Real private files and memory SQL only; native identities remain synthetic."""
    def setUp(self):
        from test_support import short_fixture_parent
        self.temporary = tempfile.TemporaryDirectory(dir=short_fixture_parent(tempfile.gettempdir()))
        self.addCleanup(self.temporary.cleanup)
        self.f = CurrentEngineeringFixture(Path(self.temporary.name))
        self.addCleanup(self.f.close)
        self.live = Path(installed.__file__).resolve().parents[2]
        for path in (measurements.CURRENT_GUARD_ARCHIVE, measurements.CURRENT_GUARD_OBSERVER_ARCHIVE):
            self.f.raw(path, (self.live / path).read_bytes())
        self.f.db.execute("ALTER TABLE tasks ADD COLUMN owner_role TEXT DEFAULT 'MAIN_INLINE'")
        self.f.db.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id='TASK-PRIVATE'",
                          (json.dumps({"task_id": "TASK-PRIVATE", "owner_role": "MAIN_INLINE", "write_set": ["work/session/private/"]}),))

    def _intent(self, leaf="guard-a"):
        f = self.f
        _, vector, command, outcome = f.guard()
        folder = "work/session/private/" + leaf
        source_raw, observer_raw = measurements.render_current_guards(f.inputs(), folder)
        source = f.raw(folder + "/canonical-command-source.json", source_raw)
        observer = f.raw(folder + "/canonical-original-wait-command-v3.json", observer_raw)
        selection = f.raw(folder + "/canonical-selection-current.json",
                          (f.root / command["selection"]["path"]).read_bytes())
        installation = f.raw(folder + "/installation.json",
                             (f.root / command["installation"]["path"]).read_bytes())
        approved = {"schema": "R141_CURRENT_GUARD_INTENT_V2", "output": folder,
                    "source": source, "observer": observer, "selection": selection, "installation": installation}
        intent = f.obj(folder + "/canonical-intent01.json", approved)
        authorization = f.event("R141_CURRENT_GUARDS_AUTHORIZED", intent)
        f.obj(folder + "/canonical-authorization01.json", authorization)
        command = copy.deepcopy(command)
        command.update(authorization=authorization, source=source, observer_source=observer, selection=selection,
                       installation=installation, source_sha256=records.digest(json.loads(source_raw)["source"].encode()),
                       observer_source_sha256=records.digest(json.loads(observer_raw)["source"].encode()))
        command["arguments"] = list(command["arguments"])
        command["arguments"][-2] = json.loads(source_raw)["source"]
        return folder, approved, vector, command, copy.deepcopy(outcome)

    def _complete(self, leaf="guard-a"):
        f = self.f
        folder, approved, vector, command, outcome = self._intent(leaf)
        for field, suffix in (("origins", "-source-origins.json"), ("resources", "-resources.json"),
                              ("stdout", "-original.stdout"), ("stderr", "-original.stderr")):
            command[field] = f.raw(folder + "/canonical01" + suffix,
                                   (f.root / command[field]["path"]).read_bytes())
        result = f.read(command["result"]["path"])
        result["source_origins_sha256"] = command["origins"]["sha256"]
        command["result"] = f.obj(folder + "/canonical01-result.json", result)
        reference = f.obj(folder + "/canonical01-original-wait.json", command)
        outcome.update(selection=approved["selection"], command_result=reference, attempts=[command["result"]],
                       installation=command["installation"], actual_module_origins=command["origins"],
                       stdout=command["stdout"], stderr=command["stderr"])
        report = f.obj(folder + "/canonical-guard-report.json",
                       {"authorization": command["authorization"],
                        "outcome": f.obj(folder + "/canonical-outcome.json", outcome)})
        return f.event("R141_CURRENT_GUARDS_OBSERVED", report), vector, command, outcome

    def test_bound_new_output_remains_consumable_after_task_finishes(self):
        phase, vector, command, outcome = self._complete()
        first = installed.current_guard_evidence(self.f.inputs(), phase, vector)
        self.assertEqual(first["original_wait"], outcome["command_result"])
        self.assertEqual(len(first["methods"]), 15)
        before = [(self.live / path).read_bytes() for path in
                  (measurements.CURRENT_GUARD_ARCHIVE, measurements.CURRENT_GUARD_OBSERVER_ARCHIVE)]
        self.f.db.execute("UPDATE tasks SET state='DONE',owner_run_id='',jsonl_raw='{}'")
        self.assertEqual(installed.current_guard_evidence(self.f.inputs(), phase, vector), first)
        output = self.f.read(command["authorization"]["evidence"]["path"])["output"]
        self.assertEqual(measurements.render_current_guards(self.f.inputs(), output),
                         tuple((self.f.root / command[k]["path"]).read_bytes() for k in ("source", "observer_source")))
        self.assertEqual(before, [(self.live / path).read_bytes() for path in
                                  (measurements.CURRENT_GUARD_ARCHIVE, measurements.CURRENT_GUARD_OBSERVER_ARCHIVE)])

    def test_invalid_output_and_actual_main_scope_refuse_before_launch(self):
        for path in ("../escape", "/absolute", "work/session//bad", "work/session/private/../bad",
                     "work/session/private/.", "work/session/private/name.", "work/session/private/CON",
                     "work/session/private/back\\slash", "work/session/private/quote\"", "work/session/private/new\nline"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "CURRENT_GUARD_OUTPUT_PATH"):
                measurements.render_current_guards(self.f.inputs(), path)
        folder, _, _, command, _ = self._intent()
        authorization = command["authorization"]
        self.assertEqual(measurements.current_guard_plan(self.f.inputs(), authorization, "01", launching=True)["output"], folder)
        for field, value in (("state", "DONE"), ("owner_run_id", "FOREIGN-RUN"),
                             ("jsonl_raw", json.dumps({"owner_role": "CHILD_WORKER", "write_set": ["work/session/private/"]})),
                             ("jsonl_raw", json.dumps({"owner_role": "MAIN_INLINE", "write_set": ["work/session/elsewhere/"]}))):
            old = self.f.db.execute("SELECT " + field + " FROM tasks WHERE task_id='TASK-PRIVATE'").fetchone()[0]
            self.f.db.execute("UPDATE tasks SET " + field + "=? WHERE task_id='TASK-PRIVATE'", (value,))
            try:
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "CURRENT_GUARD_TASK_OUTPUT"):
                    measurements.current_guard_plan(self.f.inputs(), authorization, "01", launching=True)
            finally:
                self.f.db.execute("UPDATE tasks SET " + field + "=? WHERE task_id='TASK-PRIVATE'", (old,))
        self.assertFalse((self.f.root / folder / "testtmp01").exists())

    def test_modified_rendered_code_cannot_self_reseal_source_or_observer(self):
        f = self.f
        for field, command_field, hash_field in (("source", "source", "source_sha256"),
                                                  ("observer", "observer_source", "observer_source_sha256")):
            phase, vector, command, outcome = self._complete("forged-" + field)
            approved = f.read(command["authorization"]["evidence"]["path"])
            document = f.read(approved[field]["path"])
            document["source"] += "\nFORGED_PROGRAM = True\n"
            approved[field] = f.obj(approved[field]["path"], document)
            intent = f.obj(command["authorization"]["evidence"]["path"], approved)
            authorization = f.event("R141_CURRENT_GUARDS_AUTHORIZED", intent)
            f.obj(approved["output"] + "/canonical-authorization01.json", authorization)
            command.update(authorization=authorization)
            command[command_field] = approved[field]
            command[hash_field] = records.digest(document["source"].encode())
            if field == "source":
                command["arguments"][-2] = document["source"]
            reference = f.obj(outcome["command_result"]["path"], command)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "CURRENT_RENDERED_GUARD_PROGRAM"):
                installed.current_guard_attempt(f.inputs(), reference, authorization, vector)

    def test_identical_bytes_from_another_output_do_not_supply_runtime_artifacts(self):
        f = self.f
        _, vector, command, outcome = self._complete()
        for field in ("result", "origins", "installation", "resources", "stdout", "stderr"):
            bad = copy.deepcopy(command)
            bad[field] = f.raw("work/session/private/foreign/" + Path(command[field]["path"]).name,
                               (f.root / command[field]["path"]).read_bytes())
            reference = f.obj(outcome["command_result"]["path"], bad)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "CURRENT_GUARD_OUTPUT_LOCATION|CURRENT_GUARD_INSTALLATION_BINDING"):
                installed.current_guard_attempt(f.inputs(), reference, bad["authorization"], vector)
        foreign_wait = f.obj("work/session/private/foreign/canonical01-original-wait.json", command)
        with self.assertRaisesRegex(ValueError, "CURRENT_GUARD_WAIT_LOCATION"):
            installed.current_guard_attempt(f.inputs(), foreign_wait, command["authorization"], vector)

    def test_distinct_authorized_outputs_cannot_be_merged_into_one_group(self):
        f = self.f
        _, vector, command_a, outcome_a = self._complete("group-a")
        _, _, command_b, outcome_b = self._complete("group-b")
        outcome_a["command_result"] = outcome_b["command_result"]
        outcome_a["attempts"] = outcome_b["attempts"]
        folder = f.read(command_a["authorization"]["evidence"]["path"])["output"]
        report = f.obj(folder + "/canonical-guard-report.json",
                       {"authorization": command_a["authorization"],
                        "outcome": f.obj(folder + "/canonical-outcome.json", outcome_a)})
        phase = f.event("R141_CURRENT_GUARDS_OBSERVED", report)
        with self.assertRaisesRegex(ValueError, "CURRENT_GUARD_GROUP_LOCATION"):
            installed.current_guard_evidence(f.inputs(), phase, vector)

    def test_existing_attempt_is_refused_and_its_exact_bytes_are_preserved(self):
        folder, _, _, command, _ = self._intent()
        authorization = command["authorization"]
        measurements.current_guard_plan(self.f.inputs(), authorization, "01", launching=True)
        path = folder + "/canonical01-original-wait.json"
        original = b"unmodified earlier original wait bytes\r\n"
        self.f.raw(path, original)
        with self.assertRaisesRegex(ValueError, "CURRENT_GUARD_ATTEMPT_EXISTS"):
            measurements.current_guard_plan(self.f.inputs(), authorization, "01", launching=True)
        self.assertEqual((self.f.root / path).read_bytes(), original)

    def test_changed_frozen_template_is_refused_before_rendering(self):
        f = self.f
        for path in (measurements.CURRENT_GUARD_ARCHIVE, measurements.CURRENT_GUARD_OBSERVER_ARCHIVE):
            original = (f.root / path).read_bytes()
            f.raw(path, original + b" ")
            try:
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "CHANGED_EVIDENCE"):
                    measurements.render_current_guards(f.inputs(), "work/session/private/unchanged")
            finally:
                f.raw(path, original)
        self.assertFalse((f.root / "work/session/private/unchanged").exists())
