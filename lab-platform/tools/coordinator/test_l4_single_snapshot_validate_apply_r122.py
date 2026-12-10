"""Exercise the real Main CLI, transaction ledger, archive window and SQLite commit on private fixtures."""
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import basis_inventory
import main_cli
import projections
import scoped_l4_read_snapshot_r122 as scoped
import theorem_tree_lineage as lineage
import transactions as tx
import test_scoped_same_snapshot_l4_r12 as graph_tests
from store import connect


class CombinedL4Tests(unittest.TestCase):
    def setUp(self):
        self.graph = graph_tests.ScopedCertificateTests()
        self.graph.setUp()
        # ACT11 moved this predicate to its real owner; this is the same
        # synthetic graph fixture, not a production qualification override.
        self.graph.mock(basis_inventory, "has_current_generation", return_value=True)
        self.addCleanup(self.graph.doCleanups)
        self.root = self.graph.root
        self.db = self.root/".coord/state.sqlite"
        connect(self.db, self.root).close()
        self.certs = self.root/"docs/registry/base_certificates.jsonl"
        self.certs.write_bytes(b'{"asset_id":"previous"}\n')
        self.findings = self.root/"docs/registry/findings.jsonl"
        self.findings.write_bytes(b'{"finding_id":"previous"}\n')
        projections.write_shared_projection_manifest(self.root)
        self.rows, self.seen = self.graph.graph()
        self.artifact = self.root/".lake/build/lib/lean/Fixture.olean"
        self.artifact.parent.mkdir(parents=True)
        self.artifact.write_bytes(b"bound published fixture bytes" * 8192)
        self.expected = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.phases = []
        self.windows = []
        original = self.graph.loads.side_effect
        def derive(root, contract, evidence):
            window = scoped.current(self.root.resolve())
            if window is not None and window not in self.windows:
                self.windows.append(window)
            if lineage.stream_ref(root, self.artifact)["sha256"] != self.expected:
                raise ValueError("FIXTURE_ORIGINAL_NATIVE_BYTES_CHANGED")
            return original(root, contract, evidence)
        self.graph.loads.side_effect = derive
        self.txid = "TX-" + hashlib.sha256(self._testMethodName.encode()).hexdigest()[:12]

    def command(self, action, *extra, actor="main"):
        parser = main_cli.build_parser()
        args = parser.parse_args(["transaction","--actor",actor,action,"--transaction-id",self.txid,*extra])
        args.root, args.db, args._control_plane = str(self.root), str(self.db), actor
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            returned = args.func(args)
        return returned, output.getvalue()

    def create(self, *, fast=True):
        operations = [{"op":"APPEND_FINDING","record":{"finding_id":self.txid}},
                      {"op":"ACCEPT_BASE_ASSET","record":self.rows["A"]}]
        options = ["--task-id","fixture","--expected-writes",json.dumps(
                   ["docs/registry/base_certificates.jsonl","docs/registry/findings.jsonl"]),
                   "--operations",json.dumps(operations)]
        if fast:
            options.append("--for-validate-apply")
        rc,out = self.command("create",*options)
        self.assertEqual(rc,0,out)
        self.assertEqual(self.record()["state"],"PREPARED")

    def record(self):
        return tx.transaction_load(self.root,self.txid)[1]

    def profile(self):
        return {"windows":len(self.windows),"graph_visits":len(self.seen),
                "physical_hashes":sum(w.stats["pinned_files"] for w in self.windows),
                "physical_bytes":sum(w.stats["hashed_bytes"] for w in self.windows),
                "reused_bytes":sum(w.stats["reused_bytes"] for w in self.windows),
                "all_released":all(w.closed for w in self.windows)}

    def test_scoped_result_and_real_native_counters_match_independent_commands(self):
        self.create()
        self.assertFalse(self.seen)
        original = scoped.ReadWindow.verify_for_commit
        def observe(window, binding):
            with closing(sqlite3.connect(self.db,timeout=0)) as other:
                with self.assertRaisesRegex(sqlite3.OperationalError,"locked"):
                    other.execute("BEGIN IMMEDIATE")
            self.phases.append((self.record()["state"], window, dict(window.stats)))
            return original(window,binding)
        with patch.object(scoped.ReadWindow, "verify_for_commit", new=observe):
            rc,out=self.command("validate-apply")
        self.assertEqual(rc,0,out)
        self.assertEqual([row[0] for row in self.phases],["PREPARED","APPLYING"])
        self.assertIs(self.phases[0][1],self.phases[1][1])
        first=self.record()
        self.assertEqual(first["state"],"COMMITTED")
        self.assertEqual(first["operations_applied"],["APPEND_FINDING","ACCEPT_BASE_ASSET"])
        combined=self.profile()
        self.assertTrue(combined["all_released"])
        self.assertEqual(combined["windows"],1)
        if os.name=="nt":
            self.assertEqual(combined["physical_hashes"],1)
            self.assertGreater(self.phases[1][2]["reused_bytes"],self.phases[0][2]["reused_bytes"])
        rc,out=self.command("validate-apply")
        self.assertEqual(rc,0,out)
        self.assertIn("IDEMPOTENT=TRUE",out)
        self.assertEqual(self.profile(),combined)
        self.txid+="-INDEPENDENT"
        self.windows.clear()
        self.seen.clear()
        self.create(fast=False)
        self.assertTrue(self.seen)
        for action in ("validate","apply"):
            rc,out=self.command(action)
            self.assertEqual(rc,0,out)
        second=self.record()
        self.assertEqual(second["l4_checked_inputs"],first["l4_checked_inputs"])
        independent=self.profile()
        self.assertTrue(independent["all_released"])
        self.assertGreater(independent["graph_visits"],combined["graph_visits"])
        if os.name=="nt":
            self.assertGreater(independent["physical_bytes"],combined["physical_bytes"])
        print("COMBINED_L4_FIXTURE_MEASUREMENT="+json.dumps(dict(combined=combined,
              phases=[{"journal":x[0],"reused_bytes":x[2]["reused_bytes"]} for x in self.phases],
              independent=independent,fixture_olean_bytes=self.artifact.stat().st_size),sort_keys=True))

    def test_durable_validated_crash_then_separate_cold_owner(self):
        self.create()
        original=tx.transaction_load
        tripped=[]
        def interrupt(root,txid):
            result=original(root,txid)
            if result[1].get("state")=="VALIDATED" and not tripped:
                tripped.append(True)
                raise SystemExit("fixture exit at published validation")
            return result
        with patch.object(tx,"transaction_load",side_effect=interrupt), self.assertRaises(SystemExit):
            self.command("validate-apply")
        self.assertEqual(self.record()["state"],"VALIDATED")
        self.assertFalse((self.root/"work/receipts"/(self.txid+".receipt.json")).exists())
        self.assertTrue(all(w.closed for w in self.windows))
        old=self.windows[:]
        rc,out=self.command("validate-apply")
        self.assertEqual(rc,0,out)
        self.assertEqual(self.record()["state"],"COMMITTED")
        self.assertTrue(any(w not in old for w in self.windows))

    def test_changed_validated_journal_is_refused_without_registry_writes(self):
        self.create()
        original=tx.transaction_load
        changed=[]
        before=self.certs.read_bytes(),self.findings.read_bytes()
        def mutate(root,txid):
            path,record=original(root,txid)
            if record.get("state")=="VALIDATED" and not changed:
                changed.append(True)
                record["notes"]="intervening publication"
                tx.atomic_write_json(path,record)
            return path,record
        with patch.object(tx,"transaction_load",side_effect=mutate):
            rc,out=self.command("validate-apply")
        self.assertEqual(rc,1,out)
        self.assertIn("PUBLISHED_VALIDATION_CHANGED",out)
        self.assertEqual((self.certs.read_bytes(),self.findings.read_bytes()),before)
        self.assertEqual(self.record()["state"],"VALIDATED")

    def test_late_original_source_drift_rolls_back_mixed_registry_writes(self):
        self.create()
        before=self.certs.read_bytes(),self.findings.read_bytes()
        orig=tx.apply_transaction_operations
        def mutate(conn,root,record):
            self.graph.source.write_bytes(b"replaced")
            return orig(conn,root,record)
        with patch.object(tx,"apply_transaction_operations",side_effect=mutate):
            rc,out=self.command("validate-apply")
        self.assertEqual(rc,1,out)
        self.assertIn("EVIDENCE_BINDING",out)
        self.assertEqual(self.record()["state"],"ROLLED_BACK")
        self.assertEqual((self.certs.read_bytes(),self.findings.read_bytes()),before)

    def test_late_fence_and_foreign_read_owner_are_refused(self):
        self.create()
        before=self.certs.read_bytes(),self.findings.read_bytes()
        original=scoped.current
        def foreign(root):
            if self.record()["state"]=="VALIDATED":
                return None
            return original(root)
        with patch.object(scoped,"current",side_effect=foreign):
            rc,out=self.command("validate-apply")
        self.assertEqual(rc,1,out)
        self.assertIn("VALIDATED_OWNER_OR_INPUT_CHANGED",out)
        self.assertEqual(self.record()["state"],"VALIDATED")
        self.assertEqual((self.certs.read_bytes(),self.findings.read_bytes()),before)
        rc,out=self.command("validate-apply",actor="worker")
        self.assertNotEqual(rc,0,out)
        current=tx.current_fence
        def changed(conn,task):
            if self.record()["state"]=="APPLYING":
                return 1,"other-attempt"
            return current(conn,task)
        with patch.object(tx,"current_fence",side_effect=changed):
            rc,out=self.command("validate-apply")
        self.assertEqual(rc,1,out)
        self.assertIn("FENCED_STALE_TRANSACTION",out)
        self.assertEqual(self.record()["state"],"ROLLED_BACK")
        self.assertEqual((self.certs.read_bytes(),self.findings.read_bytes()),before)

    def test_recover_commit_decision_before_external_receipt_publication(self):
        self.create()
        with patch.object(tx, "_publish_sqlite_commit", side_effect=SystemExit("fixture exit after database commit")):
            with self.assertRaises(SystemExit):
                self.command("validate-apply")
        self.assertEqual(self.record()["state"], "APPLYING")
        with closing(sqlite3.connect(self.db)) as reader:
            marker = reader.execute("SELECT value FROM meta WHERE key=?",(tx._commit_decision_key(self.txid),)).fetchone()
        self.assertTrue(marker)
        graph_count = len(self.seen)
        rc,out = self.command("validate-apply")
        self.assertEqual(rc,0,out)
        self.assertEqual(self.record()["state"],"COMMITTED")
        self.assertEqual(len(self.seen),graph_count)
        receipt = json.loads((self.root/self.record()["receipt"]).read_bytes())
        self.assertEqual(receipt,json.loads(marker[0]))

    @unittest.skipUnless(os.name == "nt", "NTFS file and namespace guards required")
    def test_normal_transaction_holds_actual_three_file_paid_map_across_both_writers(self):
        import scoped_leaf_producer_r12 as producer
        import theorem_tree_leaf as leaf
        pinned = self.root/"pinned"
        core, dll = pinned/"lib/lean/Init.olean", pinned/"bin/runtime.dll"
        for file in (core, dll):
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(file.name.encode())
        name = "B-PRIVATE-COMBINED"
        setup = self.root/".coord/build_exit"/(name+".module.setup.json")
        setup.parent.mkdir(parents=True, exist_ok=True)
        setup.write_text(json.dumps({"importArts":{"Fixture":[[str(self.artifact)]]}}))
        ref = leaf.file_bytes(self.root,setup)[1]
        inputs = {"schema":"PRIVATE_THREE_FILE_MAP","toolchain":{"pinned":"test"},
                  "parent":{"module":"Example","historical_complete_map":None},
                  "derived_setup":{"bytes":ref["bytes"],"sha256":ref["sha256"]}}
        expected = producer.artifact_map_digest(self.root,setup,pinned,reference=ref,parent=inputs["parent"])
        original = dict(job={"build_id":name},source=leaf.file_bytes(self.root,self.graph.source)[1],
                        setup_snapshot=ref,inputs=inputs,artifact_map=expected)
        self.create()
        graph = self.graph.loads.side_effect
        measured = {}
        def evaluate(root,contract,evidence):
            state = self.record()["state"]
            session = producer._paid_l4_context.get()
            if state not in measured:
                self.assertEqual(session.consume("Example",original,pinned),expected)
                measured[state] = session
            return graph(root,contract,evidence)
        self.graph.loads.side_effect = evaluate
        import build_resources
        config = self.root/"config/coordinator.toml"
        config.parent.mkdir(exist_ok=True)
        project = Path(build_resources.__file__).resolve().parents[2]
        budget = build_resources.load_budget(project)
        normalized = ["[build_resources]"] + [key+"="+json.dumps(value) for key,value in budget.items()]
        config.write_text("\n".join(normalized)+"\n", encoding="utf8")
        self.assertEqual(build_resources.load_budget(self.root), budget)
        rc,out = self.command("validate-apply")
        self.assertEqual(rc,0,out)
        self.assertEqual(set(measured),{"PREPARED","APPLYING"})
        self.assertIs(measured["PREPARED"],measured["APPLYING"])
        self.assertTrue(measured["PREPARED"].closed)
        row, = [json.loads(s.partition("=")[2]) for s in out.splitlines()
                if s.startswith("TRANSACTION_L4_PAID_INPUTS=")]
        self.assertEqual(row["validated_checkpoint"]["issued"],1)
        self.assertEqual(row["validated_checkpoint"]["precommit_namespace_checks"],1)
        self.assertEqual(row["issued"],2)
        self.assertEqual(row["precommit_namespace_checks"],2)
        self.assertEqual(row["retained_inputs"],3)
        pub, = row["original_publications"]
        self.assertEqual((pub["visits"],pub["full_cold_passes"]), (2,1))
        self.assertEqual((pub["counts"]["artifact_opens"],pub["counts"]["whole_map_hits"]), (3,1))
        self.assertEqual(pub["artifact_map"],expected)
        print("COMBINED_L4_PAID_FIXTURE_MEASUREMENT="+json.dumps(dict(
            issued=row["issued"], precommit_namespace_checks=row["precommit_namespace_checks"],
            retained_inputs=row["retained_inputs"], visits=pub["visits"],
            full_cold_passes=pub["full_cold_passes"], artifact_opens=pub["counts"]["artifact_opens"],
            whole_map_hits=pub["counts"]["whole_map_hits"], artifact_map=pub["artifact_map"],
            full_receipt_sha256=hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest()),sort_keys=True))

    def test_fast_preparation_checks_bound_envelope_and_expected_write(self):
        self.rows["A"]["acceptance"]["sha256"]="0"*64
        ops=json.dumps([{"op":"ACCEPT_BASE_ASSET","record":self.rows["A"]}])
        rc,out=self.command("create","--for-validate-apply","--task-id","fixture","--expected-writes","[]","--operations",ops)
        self.assertEqual(rc,1,out)
        self.assertIn("not_expected",out)
        self.assertIn("EVIDENCE_BINDING",out)
        self.assertFalse(self.seen)
        self.assertFalse(tx.transaction_path(self.root,self.txid).exists())
