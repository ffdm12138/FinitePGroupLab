"""Small L4 graph checks; all source, registry and envelope data are test-owned."""
import transaction_validation
import basis_portfolio
from contextlib import ExitStack, closing, contextmanager
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import asset_semantics_v2 as sem
import basis_generation as generation
from basis_inventory import canonical_hash
import basis_portfolio as portfolio
import theorem_tree_lineage as lineage


class ScopedCertificateTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.portfolio_path = self.root / portfolio.PORTFOLIO
        self.portfolio_path.parent.mkdir(parents=True)
        self.portfolio_path.write_text("{}", encoding="utf-8")
        self.source = self.root / "proof.lean"
        self.source.write_bytes(b"original")
        self.contract = {"asset_id":"A", "family":"test", "statement_track":"exact",
            "accepted_scope":{"domain":"A"}, "assurance_profile":sem.PROFILE,
            "source_files":["proof.lean"], "declarations":["a"], "critical_declarations":[],
            "consumer_theorem_ids":[], "dependency_asset_ids":[], "dependency_requirements":[]}
        self.snapshot = {"snapshot_sha256":"5"*64, "files":{"proof.lean":self.digest(b"original")},
            "lexical_risks":[], "registry_rows_sha256":canonical_hash({"object":{}, "gate":{}})}
        self.env = {"declarations":["a"], "axioms_by_declaration":{"a":["propext"]},
            "dependency_tree":{"exact":True}, "lineage":{"mathematical_inputs_sha256":"7"*64}}
        self.scope = {"profile":sem.PROFILE, "asset_id":"A",
            "contract_sha256":canonical_hash(self.contract),"snapshot_sha256":self.snapshot["snapshot_sha256"],
            "statement_track":"exact","accepted_scope":self.contract["accepted_scope"]}
        dossier = dict(self.scope, schema=sem.BOUNDED_DOSSIER_SCHEMA, identities={}, review={},
            source_reconstruction={"citations":[{"path":"proof.lean"}],"quantifiers":[], "hypotheses":[],
                                   "conclusion":"proof", "definitions":[]}, formal_interpretation={},
            critical_definitions={}, mathematical_adjudication={}, consumers=[], new_findings=[],challenges=[])
        deps = self.file("deps.json", {"bound":"dependency"})
        self.environment_ref = self.file("environment.json",self.env)
        self.accept = dict(self.scope,schema=lineage.CERTIFICATE_SCHEMA, source_bindings=self.snapshot["files"],
            environment_evidence=self.environment_ref, semantic_dossier=self.file("dossier.json",dossier),
            dependency_evidence=deps,main_review=self.file("review.json",{"actual":True}),main_event_id=117)
        self.row = {"schema":sem.ACCEPTANCE_SCHEMA,"profile":sem.PROFILE,"asset_id":"A",
                    "acceptance":self.file("accept.json",self.accept)}
        self.loads = self.mock(lineage,"load_asset_context",side_effect=self.derive)
        self.mock(sem,"validate_profile_contract")
        for name in ("validate_source_reconstruction","_bounded_formal","_challenges",
                     "_read_ledger","_bounded_consumers","_dependencies"):
            self.mock(sem,name,return_value=[])
        self.review = self.mock(sem,"_official_review")
        self.mock(portfolio,"read_json_strict",return_value={})
        self.mock(portfolio,"validate_portfolio",return_value=[self.contract])
        self.mock(portfolio,"read_rows",return_value={})
        self.mock(portfolio,"read_rows_strict",return_value={})
        self.mock(generation,"has_current_generation",return_value=True)

    @staticmethod
    def digest(raw):
        return hashlib.sha256(raw).hexdigest()

    def mock(self,obj,name,**kw):
        return self.stack.enter_context(patch.object(obj,name,**kw))

    def file(self,leaf,value):
        rel = lineage.MAIN + leaf
        path = self.root/rel
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(value,sort_keys=True).encode()
        path.write_bytes(raw)
        return {"path":rel,"sha256":self.digest(raw)}

    def derive(self,root,contract,evidence):
        self.assertEqual(evidence,self.environment_ref)
        return {"contract":deepcopy(contract),"snapshot":deepcopy(self.snapshot),
                "environment":deepcopy(sem.bound_json(root,evidence))}

    def test_report_and_final_independent_check_each_load_once(self):
        self.assertEqual(portfolio.validate_acceptance_proposal(self.root,self.row),[])
        self.assertEqual(self.loads.call_count,2)
        self.assertEqual(self.review.call_count,2)

    def test_unchanged_portfolio_parsed_once_and_source_still_checked(self):
        with patch.object(portfolio, "strict_json", wraps=portfolio.strict_json) as read:
            self.assertEqual(portfolio.validate_acceptance_proposal(self.root, self.row), [])
            self.assertEqual(read.call_count, 1)
            self.assertEqual(self.loads.call_count, 2)

    def test_changed_portfolio_reparsed_even_when_original_timestamp_restored(self):
        self.portfolio_path.write_text('{"a":1,"b":2}', encoding="utf-8")
        prior = self.portfolio_path.stat()
        def change(root, contract, ref):
            self.portfolio_path.write_text('{"a":1,"a":2}', encoding="utf-8")
            os.utime(self.portfolio_path, ns=(prior.st_atime_ns, prior.st_mtime_ns))
            return self.derive(root, contract, ref)
        self.loads.side_effect = change
        self.assertIn("DUPLICATE_JSON_KEY", str(portfolio.validate_acceptance_proposal(self.root, self.row)))

    def test_unrelated_changed_portfolio_is_fully_reparsed(self):
        def change(root, contract, ref):
            self.portfolio_path.write_text('{"unrelated":1}', encoding="utf-8")
            return self.derive(root, contract, ref)
        self.loads.side_effect = change
        with patch.object(portfolio, "strict_json", wraps=portfolio.strict_json) as read:
            self.assertEqual(portfolio.validate_acceptance_proposal(self.root, self.row), [])
            self.assertEqual(read.call_count, 2)

    def test_mutated_in_memory_contract_refused_when_file_has_same_bytes(self):
        before = portfolio._check_report_inputs
        def change(*args, **kwargs):
            self.contract.update(family="changed")
            return before(*args, **kwargs)
        with patch.object(portfolio, "_check_report_inputs", side_effect=change):
            self.assertIn("L4_REPORT_REGISTERED_INPUT_CHANGED", str(portfolio.validate_acceptance_proposal(self.root, self.row)))

    def test_stamped_operation_and_registry_mismatch_reject_before_dynamic_reads(self):
        import sqlite3
        import transactions as tx
        rows, _ = self.graph()
        record = {"task_id": "fixture", "expected_writes": [portfolio.CERTIFICATES],
                  "operations": [{"op": "ACCEPT_BASE_ASSET", "record": rows["A"]}]}
        with sqlite3.connect(":memory:") as conn:
            stamp = {}
            self.assertEqual(transaction_validation.transaction_validate_record(self.root, conn, record, acceptance_inputs=stamp)[0], [])
            record["l4_checked_inputs"] = stamp
            baseline = self.loads.call_count
            swapped = deepcopy(record)
            swapped["operations"][0]["note"] = "changed"
            self.assertIn("L4_CHECKED_INPUTS_CHANGED", str(transaction_validation.transaction_validate_record(self.root, conn, swapped)[0]))
            rows["D"] = dict(rows["D"], changed=True)
            self.assertIn("L4_CHECKED_INPUTS_CHANGED", str(transaction_validation.transaction_validate_record(self.root, conn, record)[0]))
            self.assertEqual(self.loads.call_count, baseline)

    def test_public_caller_context_is_compared_with_fresh_environment(self):
        fake = self.derive(self.root,self.contract,self.environment_ref)
        fake["environment"]["axioms_by_declaration"]["a"]=["invented"]
        result = lineage.validate_certificate(self.root,self.contract,self.snapshot,self.row,context=fake)
        self.assertEqual(self.loads.call_count,1)
        self.assertIn("ACCEPTANCE_CONTEXT_CHANGED",str(result["reasons"]))
        self.review.assert_not_called()

    def test_mutated_same_size_source_refuses_next_operation(self):
        self.assertEqual(portfolio.validate_acceptance_proposal(self.root,self.row),[])
        self.source.write_bytes(b"replaced")
        self.assertIn("EVIDENCE_BINDING",str(portfolio.validate_acceptance_proposal(self.root,self.row)))
        self.assertEqual(self.review.call_count,2)

    def test_nonstandard_axiom_is_not_paid(self):
        actual=self.derive(self.root,self.contract,self.environment_ref)
        actual["environment"]["axioms_by_declaration"]["a"]=["sorryAx"]
        self.loads.side_effect=None
        self.loads.return_value=actual
        self.assertIn("NONSTANDARD_AXIOM",str(portfolio.validate_acceptance_proposal(self.root,self.row)))
        self.review.assert_not_called()

    def test_registry_snapshot_must_match(self):
        self.snapshot["registry_rows_sha256"]="0"*64
        self.assertIn("GENERATION_SCOPED_CURRENT_CONTEXT_CHANGED",
                      str(portfolio.validate_acceptance_proposal(self.root,self.row)))

    def test_legacy_report_does_not_authorize_a_new_proposal(self):
        self.mock(generation,"has_current_generation",return_value=False)
        fake={"contract":self.contract,"snapshot":self.snapshot,"current_asset_evidence":{"status":sem.VALID}}
        self.mock(portfolio,"report",return_value={"assets":{"A":fake}})
        self.source.write_bytes(b"replaced")
        self.assertIn("EVIDENCE_BINDING",str(portfolio.validate_acceptance_proposal(self.root,self.row)))


    def graph(self, conflicting=False, topology=None):
        graph = topology or {"D":[], "B":["D"], "C":["D"], "A":["B","C"]}
        contracts, rows, snapshots = {}, {}, {}
        old_dossier = sem.bound_json(self.root,self.accept["semantic_dossier"])
        for key, deps in graph.items():
            con = dict(self.contract,asset_id=key,dependency_asset_ids=deps,
                       dependency_requirements=[{"asset_id":d,"profile":sem.PROFILE,
                         "contract_sha256":canonical_hash(contracts[d]),
                         "accepted_scope":contracts[d]["accepted_scope"]} for d in deps])
            contracts[key] = con
            scope = dict(self.scope,asset_id=key,contract_sha256=canonical_hash(con))
            snapshots[key] = deepcopy(self.snapshot)
            dossier = dict(old_dossier,**scope)
            acceptance = dict(self.accept,**scope)
            acceptance["semantic_dossier"] = self.file(key+"-dossier.json",dossier)
            rows[key] = dict(self.row,asset_id=key,acceptance=self.file(key+"-accept.json",acceptance))
        self.mock(portfolio,"validate_portfolio",return_value=list(contracts.values()))
        self.mock(portfolio,"read_rows_strict",return_value=rows)
        seen=[]
        def derive(root,contract,ref):
            key=contract["asset_id"]
            seen.append(key)
            for child in contract["dependency_asset_ids"]:
                verdict=lineage.validate_certificate(root,contracts[child],snapshots[child],rows[child])
                if verdict["status"] != sem.VALID:
                    raise ValueError("PARENT_CURRENT_ACCEPTANCE: "+str(verdict["reasons"]))
                verdict["consumer_use_assurance"]="mutated only in caller"
            current=self.derive(root,contract,ref)
            if conflicting and key=="D" and seen.count(key)>1:
                current["environment"]["lineage"]["mathematical_inputs_sha256"]="1"*64
            return current
        self.loads.side_effect=derive
        return rows, seen

    def test_diamond_parents_are_freshly_read_at_the_original_boundaries(self):
        rows, seen = self.graph()
        self.assertEqual(portfolio.validate_acceptance_proposal(self.root, rows["A"]), [])
        self.assertEqual(seen, ["D","B","D","C","D","A","B","D","C","D","A","B","D","C","D"])

    def test_external_authority_changes_after_report_reach_original_final_gate(self):
        import sqlite3
        rows, _ = self.graph()
        with closing(sqlite3.connect(self.root/"coord.sqlite")) as conn, conn:
            conn.execute("CREATE TABLE authority(terminal TEXT)")
            conn.execute("INSERT INTO authority VALUES ('BUILD_PASS')")
            conn.commit()
        artifact = self.root/"producer.original"
        tool = self.root/"git-selected-tool"
        artifact.write_bytes(b"native")
        tool.write_bytes(b"pinned")
        prior_derive = self.loads.side_effect
        prior_report = portfolio._per_asset_report
        for changed in ("database","artifact","tool"):
            with self.subTest(changed=changed):
                def derive(root,contract,ref):
                    if contract["asset_id"]=="D":
                        with closing(sqlite3.connect(self.root/"coord.sqlite")) as conn, conn:
                            row = conn.execute("SELECT terminal FROM authority").fetchone()
                        if row != ("BUILD_PASS",) or artifact.read_bytes()!=b"native" or tool.read_bytes()!=b"pinned":
                            raise ValueError("ACTUAL_AUTHORITY_CHANGED:"+changed)
                    return prior_derive(root,contract,ref)
                def after(*args, **kwargs):
                    report = prior_report(*args, **kwargs)
                    if changed == "database":
                        with closing(sqlite3.connect(self.root/"coord.sqlite")) as conn, conn:
                            conn.execute("UPDATE authority SET terminal='BUILD_FAIL'")
                    elif changed == "artifact":
                        artifact.write_bytes(b"alter!")
                    else:
                        tool.write_bytes(b"change")
                    return report
                self.loads.side_effect=derive
                with patch.object(portfolio,"_per_asset_report",side_effect=after):
                    self.assertIn("ACTUAL_AUTHORITY_CHANGED:"+changed,str(portfolio.validate_acceptance_proposal(self.root,rows["A"])))
                with closing(sqlite3.connect(self.root/"coord.sqlite")) as conn, conn:
                    conn.execute("UPDATE authority SET terminal='BUILD_PASS'")
                artifact.write_bytes(b"native")
                tool.write_bytes(b"pinned")

    def test_report_detects_source_replacement_after_parent_was_observed(self):
        imported = self.root / "external-proof.lean"
        imported.write_bytes(b"original")
        self.accept["source_bindings"] = dict(self.snapshot["files"])
        self.snapshot["files"]["external-proof.lean"] = self.digest(b"original")
        rows, _ = self.graph()
        initial=imported.stat()
        before = self.loads.side_effect
        def switched(root, contract, evidence):
            current = before(root,contract,evidence)
            if contract["asset_id"]=="A":
                imported.write_bytes(b"replaced")
                os.utime(imported,ns=(initial.st_atime_ns,initial.st_mtime_ns))
            return current
        self.loads.side_effect=switched
        self.assertIn("EVIDENCE_BINDING",str(portfolio.validate_acceptance_proposal(self.root,rows["A"])))

    def test_report_detects_protected_dossier_replacement_after_original_parent_return(self):
        rows, _ = self.graph()
        dossier=sem.bound_json(self.root,rows["D"]["acceptance"])["semantic_dossier"]
        path=self.root/dossier["path"]
        before=self.loads.side_effect
        def switched(root,contract,evidence):
            current=before(root,contract,evidence)
            if contract["asset_id"]=="A":
                raw=path.read_bytes()
                path.write_bytes(raw.replace(b'"proof"',b'"other"'))
            return current
        self.loads.side_effect=switched
        self.assertIn("EVIDENCE_BINDING",str(portfolio.validate_acceptance_proposal(self.root,rows["A"])))

    def test_report_detects_registered_parent_replacement(self):
        rows, _ = self.graph()
        other=deepcopy(rows)
        other["D"]=dict(other["D"], acceptance=self.file("different-registered.json",self.accept))
        self.mock(portfolio,"read_rows_strict",side_effect=[rows,other])
        self.assertIn("L4_REPORT_REGISTERED_INPUT_CHANGED",str(portfolio.validate_acceptance_proposal(self.root,rows["A"])))

    def test_validation_binding_keeps_exact_inputs_and_never_skips_fresh_apply(self):
        import sqlite3
        import transactions as tx
        record={"task_id":"fixture","expected_writes":["docs/registry/base_certificates.jsonl"],
                "operations":[{"op":"ACCEPT_BASE_ASSET","record":self.row}]}
        with sqlite3.connect(":memory:") as conn:
            observed={}
            errors,_=transaction_validation.transaction_validate_record(self.root,conn,record,acceptance_inputs=observed)
            self.assertEqual(errors,[])
            self.assertEqual(observed["0"]["binding"]["assets"][0]["certificate_sha256"],canonical_hash(self.row))
            record["l4_checked_inputs"]=observed
            before=self.loads.call_count
            self.assertEqual(transaction_validation.transaction_validate_record(self.root,conn,record)[0],[])
            self.assertEqual(self.loads.call_count,before+2)
            swapped=deepcopy(record)
            swapped["l4_checked_inputs"]["0"]["operation_sha256"]="0"*64
            self.assertIn("L4_CHECKED_INPUTS_CHANGED",transaction_validation.transaction_validate_record(self.root,conn,swapped)[0])
            self.source.write_bytes(b"replaced")
            errors,_=transaction_validation.transaction_validate_record(self.root,conn,record)
            self.assertIn("EVIDENCE_BINDING",str(errors))
            self.assertIn("L4_CHECKED_INPUTS_CHANGED",errors)
            del record["l4_checked_inputs"]
            self.assertIn("EVIDENCE_BINDING",str(transaction_validation.transaction_validate_record(self.root,conn,record)[0]))

    def _run_writer_case(self, *, sealed, replace_parent, mixed=False):
        import contextlib
        import io
        from types import SimpleNamespace
        import projections as pj
        import transactions as tx
        from store import connect

        rows, _ = self.graph()
        path = self.root / "docs/registry/base_certificates.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        def registry():
            return "".join(json.dumps(rows[k], sort_keys=True)+"\n" for k in ("B","C","D")).encode()
        path.write_bytes(registry())
        self.mock(portfolio, "read_rows_strict", side_effect=sem.read_rows_strict)
        findings = self.root/"docs/registry/findings.jsonl"
        original_findings = b'{"finding_id":"F0"}\n'
        if mixed:
            findings.write_bytes(original_findings)
        pj.write_shared_projection_manifest(self.root)
        db = self.root / ".coord/state.sqlite"
        connect(db, self.root).close()
        txid = "TX-L4-FIXTURE"
        record = {"transaction_id":txid,"task_id":"fixture","actor":"main","state":"PREPARED","handoff":"",
                  "expected_writes":[portfolio.CERTIFICATES],"operations":[{"op":"ACCEPT_BASE_ASSET","record":rows["A"]}],
                  "preconditions":[],"postconditions":[]}
        if mixed:
            record["operations"].insert(0,{"op":"APPEND_FINDING","record":{"finding_id":"F1","value":"tentative"}})
            record["expected_writes"].append("docs/registry/findings.jsonl")
        txpath = tx.transaction_path(self.root,txid)
        txpath.parent.mkdir(parents=True,exist_ok=True)
        txpath.write_text(json.dumps(record),encoding="utf8")
        args = SimpleNamespace(root=str(self.root),db=str(db),transaction_action="validate",
                               transaction_id=txid,actor="main",_control_plane="main")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(tx.cmd_transaction(args),0,out.getvalue())
        qualified = json.loads(txpath.read_bytes())
        initial_binding = qualified["l4_checked_inputs"][str(int(mixed))]["binding"]
        self.assertEqual(qualified["state"],"VALIDATED")
        if not sealed:
            del qualified["l4_checked_inputs"]
            txpath.write_text(json.dumps(qualified),encoding="utf8")

        initial_row = rows["D"]
        acceptance = sem.bound_json(self.root,initial_row["acceptance"])
        original_dossier = sem.bound_json(self.root,acceptance["semantic_dossier"])
        alternate = dict(acceptance,semantic_dossier=self.file("second-D-dossier.json",original_dossier))
        alternate_row = dict(initial_row,acceptance=self.file("second-D-official.json",alternate))
        self.assertNotEqual(initial_row["acceptance"]["sha256"],alternate_row["acceptance"]["sha256"])
        before = transaction_validation.transaction_validate_record
        def preflight(root, conn, rec, **kw):
            errors, handoff = before(root,conn,rec,**kw)
            self.assertEqual(errors,[])
            if replace_parent:
                # An independent projected replacement finishes after preflight and before
                # the test subject captures its before-image or acquires BEGIN IMMEDIATE.
                capture = pj.capture_shared_projection(root,[str(path)],operation="INDEPENDENT_TEST_PARENT")
                rows["D"] = alternate_row
                path.write_bytes(registry())
                pj.commit_shared_projection(root,capture,[str(path)])
                errors2, second_binding = portfolio.validated_acceptance_inputs(root,rows["A"])
                self.assertEqual(errors2,[])
                self.assertNotEqual(second_binding,initial_binding)
            return errors, handoff

        reached_writer = []
        apply = tx.apply_transaction_operations
        def actual_writer(conn,root,rec):
            reached_writer.append(conn.in_transaction)
            return apply(conn,root,rec)

        seen_tentative_write = []
        bound_inputs = portfolio.validated_acceptance_inputs
        def bound_reader(root,payload,**kwargs):
            if mixed and b'"F1"' in findings.read_bytes():
                seen_tentative_write.append(True)
            return bound_inputs(root,payload,**kwargs)

        args.transaction_action = "apply"
        with patch.object(transaction_validation,"transaction_validate_record",side_effect=preflight), \
             patch.object(tx,"apply_transaction_operations",side_effect=actual_writer), \
             patch.object(basis_portfolio,"validated_acceptance_inputs",side_effect=bound_reader) as bound, \
             patch.object(basis_portfolio,"validate_acceptance_proposal",wraps=portfolio.validate_acceptance_proposal) as unbound, \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = tx.cmd_transaction(args)
        self.assertEqual(reached_writer,[True])
        self.assertEqual((bound.call_count,unbound.call_count),(2,0) if sealed else (0,2))
        final = json.loads(txpath.read_bytes())
        ok = not (sealed and replace_parent)
        self.assertEqual(rc,0 if ok else 1,out.getvalue())
        self.assertEqual(final["state"],"COMMITTED" if ok else "ROLLED_BACK")
        self.assertEqual((self.root/"work/receipts"/(txid+".receipt.json")).is_file(),ok)
        self.assertEqual(pj.verify_shared_projection_manifest(self.root),(True,[]))
        current = sem.read_rows_strict(self.root,portfolio.CERTIFICATES,"asset_id")
        self.assertEqual(current["D"],alternate_row if replace_parent else initial_row)
        if ok:
            self.assertEqual(current["A"],rows["A"])
        else:
            self.assertIn("L4_CHECKED_INPUTS_CHANGED",out.getvalue())
            self.assertEqual(path.read_bytes(),registry())
            if mixed:
                self.assertEqual(seen_tentative_write,[True])
                self.assertEqual(findings.read_bytes(),original_findings)
            self.assertNotIn("A",current)
            self.assertEqual(final["projection_journal_result"]["outcome"],"ROLLED_BACK")
            with closing(connect(db,self.root)) as conn:
                count = conn.execute("SELECT count(*) FROM events WHERE event_type='ARCHITECTURE_TRANSACTION'").fetchone()[0]
            self.assertEqual(count,0)

    def test_locked_gate_refuses_distinct_valid_parent_and_preserves_external_change(self):
        self._run_writer_case(sealed=True,replace_parent=True)

    def test_mixed_batch_restores_byte_exact_earlier_write_after_lock_refusal(self):
        self._run_writer_case(sealed=True,replace_parent=True,mixed=True)

    def test_locked_gate_commits_identical_new_binding(self):
        self._run_writer_case(sealed=True,replace_parent=False)

    def test_unstamped_record_revalidates_and_uses_current_valid_parent_under_lock(self):
        self._run_writer_case(sealed=False,replace_parent=True)



class L4WriterBoundaryTests(unittest.TestCase):
    def setUp(self):
        import projections
        import transactions
        from store import connect
        self.tx = transactions
        self.pj = projections
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.findings = self.root / "docs/registry/findings.jsonl"
        self.findings.parent.mkdir(parents=True)
        self.findings.write_text('{"finding_id":"base"}\n', encoding="utf8")
        self.certs = self.root / portfolio.CERTIFICATES
        self.certs.write_text('{"asset_id":"prior"}\n', encoding="utf8")
        self.pj.write_shared_projection_manifest(self.root)
        self.db = self.root / ".coord/state.sqlite"
        connect(self.db, self.root).close()
        # This fixture exercises actual transaction and projection ownership.
        # Mathematical verdicts themselves are covered by ScopedCertificateTests.
        patcher = patch.object(basis_portfolio, "validate_acceptance_proposal", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def prepare(self, txid, *, mixed=True, post=None, pre=None):
        from types import SimpleNamespace
        ops = [{"op": "APPEND_FINDING", "record": {"finding_id": txid}}]
        paths = ["docs/registry/findings.jsonl"]
        if mixed:
            ops.append({"op": "ACCEPT_BASE_ASSET", "record": {"asset_id": txid}})
            paths.append(portfolio.CERTIFICATES)
        record = {"transaction_id": txid, "state": "VALIDATED", "actor": "main", "task_id": "fixture",
                  "preconditions": pre or [], "postconditions": post or [],
                  "expected_writes": paths, "operations": ops, "handoff": ""}
        path = self.tx.transaction_path(self.root, txid)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding="utf8")
        return SimpleNamespace(root=str(self.root), db=str(self.db), transaction_action="apply",
                               transaction_id=txid, actor="main", _control_plane="main")

    def journal(self, args):
        return json.loads(self.tx.transaction_path(self.root, args.transaction_id).read_bytes())

    def run_tx(self, args):
        import contextlib
        import io
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = self.tx.cmd_transaction(args)
        return code, output.getvalue()

    def race_before_writer(self, other):
        original = self.tx.begin_immediate
        fired = False
        def enter(connection):
            nonlocal fired
            if not fired:
                fired = True
                other()
            return original(connection)
        return patch.object(self.tx, "begin_immediate", side_effect=enter)

    def test_explicit_l4_rollback_holds_writer_and_releases_it_on_failure(self):
        import sqlite3
        for fail in (False, True):
            subject = self.prepare("TX-WITHDRAW-" + str(int(fail)))
            subject.transaction_action = "rollback"
            subject.reason = "fixture"
            before = self.certs.read_bytes(), self.findings.read_bytes()
            original = self.tx.atomic_write_json
            observed = []
            def write(path, value):
                with closing(sqlite3.connect(self.db, isolation_level=None, timeout=0)) as rival:
                    with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        rival.execute("BEGIN IMMEDIATE")
                observed.append(value["state"])
                if fail:
                    raise ValueError("FIXTURE_ROLLBACK_WRITE_FAILURE")
                return original(path, value)
            with self.subTest(fail=fail), patch.object(self.tx, "atomic_write_json", side_effect=write):
                code, output = self.run_tx(subject)
            self.assertEqual(code, int(fail), output)
            self.assertEqual(observed, ["ROLLED_BACK"])
            self.assertEqual(self.journal(subject)["state"], "VALIDATED" if fail else "ROLLED_BACK")
            self.assertEqual((self.certs.read_bytes(), self.findings.read_bytes()), before)
            with closing(sqlite3.connect(self.db, isolation_level=None, timeout=0)) as rival:
                rival.execute("BEGIN IMMEDIATE")
                rival.execute("ROLLBACK")

    def test_both_legacy_proposal_reads_join_the_same_transaction_only(self):
        import scoped_l4_read_snapshot_r122 as scope
        subject = self.prepare("TX-BOUND-WINDOW")
        observed = []
        def proposal(root, row):
            window = scope.current(root.resolve())
            self.assertIsNotNone(window)
            observed.append((window, window.transaction_binding))
            return []
        with patch.object(basis_portfolio, "validate_acceptance_proposal", side_effect=proposal):
            code, output = self.run_tx(subject)
        self.assertEqual(code, 0, output)
        self.assertEqual(len(observed), 2)
        self.assertEqual(observed[0], observed[1])
        self.assertTrue(observed[0][0].closed)
        self.assertIsNone(scope.current(self.root.resolve()))

    def test_throwing_final_guard_restores_before_images_under_writer(self):
        import sqlite3
        import scoped_l4_read_snapshot_r122 as scope
        subject = self.prepare("TX-LAST-GUARD")
        before = self.findings.read_bytes(), self.certs.read_bytes()
        def refuse(window, binding):
            self.assertIs(scope.current(self.root.resolve()), window)
            self.assertEqual(window.transaction_binding, binding)
            self.assertIn(b"TX-LAST-GUARD", self.certs.read_bytes())
            with closing(sqlite3.connect(self.db, timeout=0)) as other:
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    other.execute("BEGIN IMMEDIATE")
            raise ValueError("fixture final bytes changed")
        with patch.object(scope.ReadWindow, "verify_for_commit", new=refuse):
            code, output = self.run_tx(subject)
        self.assertEqual(code, 1, output)
        self.assertIn("fixture final bytes changed", output)
        self.assertEqual(self.journal(subject)["state"], "ROLLED_BACK")
        self.assertEqual((self.findings.read_bytes(), self.certs.read_bytes()), before)
        self.assertFalse((self.root / "work/receipts/TX-LAST-GUARD.receipt.json").exists())
        self.assertTrue(self.pj.verify_shared_projection_manifest(self.root)[0])

    def test_scheduled_resource_guard_refuses_after_last_input_check(self):
        from contextlib import contextmanager
        import scoped_l4_read_snapshot_r122 as scope
        subject = self.prepare("TX-LOW-RESERVE")
        trace = []
        original = scope.ReadWindow.verify_for_commit
        @contextmanager
        def monitor(root, conn, txid):
            def check():
                if self.journal(subject)["state"] == "APPLYING":
                    self.assertTrue(conn.in_transaction)
                    trace.append("budget")
                    raise ValueError("fixture system reserve")
            yield check
        def verified(window, binding):
            original(window, binding)
            trace.append("verified")
        with patch.object(self.tx.perf_resources,"heavy_l4",new=monitor), patch.object(scope.ReadWindow,"verify_for_commit",new=verified):
            code, output = self.run_tx(subject)
        self.assertEqual(code, 1, output)
        self.assertIn("fixture system reserve",output)
        self.assertEqual(trace,["verified","budget"])
        self.assertEqual(self.journal(subject)["state"],"ROLLED_BACK")

    def test_paid_scope_spans_both_proposals_and_checks_under_writer(self):
        from contextlib import contextmanager
        import sqlite3
        import scoped_leaf_producer_r12 as leaf
        subject = self.prepare("TX-PAID-OWNER")
        trace = []
        class Paid:
            def verify_for_commit(provider):
                self.assertEqual(self.journal(subject)["state"],"APPLYING")
                with closing(sqlite3.connect(self.db,timeout=0)) as other:
                    with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        other.execute("BEGIN IMMEDIATE")
                trace.append("verify")
                return {"issued":0}
        @contextmanager
        def counted(root,txid,check):
            self.assertTrue(callable(check))
            self.assertEqual(txid,subject.transaction_id)
            trace.append("enter")
            try: yield Paid()
            finally: trace.append(self.journal(subject)["state"])
        def proposal(root, payload):
            self.assertIn("enter",trace)
            self.assertNotIn("verify",trace)
            trace.append("proposal")
            return []
        with patch.object(leaf,"paid_l4_scope",new=counted), patch.object(
                basis_portfolio,"validate_acceptance_proposal",side_effect=proposal):
            code,output=self.run_tx(subject)
        self.assertEqual(code,0,output)
        self.assertEqual(trace,["enter","proposal","proposal","verify","COMMITTED"])

    def test_paid_namespace_refusal_restores_the_mixed_publications(self):
        from contextlib import contextmanager
        import scoped_leaf_producer_r12 as leaf
        subject=self.prepare("TX-PAID-CHANGED")
        before=self.certs.read_bytes(),self.findings.read_bytes()
        class Paid:
            def verify_for_commit(provider):
                raise ValueError("published setup namespace changed")
        @contextmanager
        def refusing(*args):yield Paid()
        with patch.object(leaf,"paid_l4_scope",new=refusing):
            code,output=self.run_tx(subject)
        self.assertEqual(code,1,output)
        self.assertIn("published setup namespace changed",output)
        self.assertEqual(self.journal(subject)["state"],"ROLLED_BACK")
        self.assertEqual((self.certs.read_bytes(),self.findings.read_bytes()),before)

    def test_optional_measurement_io_failure_cannot_reverse_durable_decision(self):
        subject=self.prepare("TX-TELEMETRY-WRITER")
        orig=self.tx.emit
        def closed(line):
            if line.startswith("TRANSACTION_L4_PAID_INPUTS="):
                self.assertEqual(self.journal(subject)["state"],"COMMITTED")
                raise BrokenPipeError("closed optional measurement sink")
            return orig(line)
        with patch.object(self.tx._L4PaidInputs,"verify_for_commit",return_value={"issued":1}), patch.object(self.tx,"emit",side_effect=closed):
            code,output=self.run_tx(subject)
        self.assertEqual(code,0,output)
        self.assertEqual(self.journal(subject)["state"],"COMMITTED")

    def test_non_io_measurement_sink_error_cannot_reverse_durable_decision(self):
        subject = self.prepare("TX-TELEMETRY-ENCODING")
        with patch.object(self.tx._L4PaidInputs, "verify_for_commit", return_value={"issued": object()}):
            code, output = self.run_tx(subject)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.journal(subject)["state"], "COMMITTED")

    def test_no_throwing_revalidation_after_durable_commit(self):
        import scoped_l4_read_snapshot_r122 as scope
        subject = self.prepare("TX-RELEASE")
        events = []
        verify = scope.ReadWindow.verify_paths
        release = scope.ReadWindow.release
        def checked(window):
            events.append(("check",self.journal(subject)["state"]))
            return verify(window)
        def released(window):
            events.append(("release",self.journal(subject)["state"]))
            return release(window)
        with patch.object(scope.ReadWindow,"verify_paths",new=checked), patch.object(scope.ReadWindow,"release",new=released):
            code, output = self.run_tx(subject)
        self.assertEqual(code, 0, output)
        self.assertEqual(events, [("check","APPLYING"),("release","COMMITTED")])

    def test_later_failed_mixed_writer_preserves_completed_competitor_and_holds_lock_through_restore(self):
        import sqlite3
        competing = self.prepare("TX-WINNER", mixed=False)
        subject = self.prepare("TX-LOSER", post=["PATH_EXISTS:work/missing"])
        original = self.tx.atomic_write_bytes
        protected_restores = []
        def checked_restore(path, raw):
            if (path == self.findings and self.journal(subject)["state"] == "APPLYING"
                    and b"TX-WINNER" in raw and b"TX-LOSER" not in raw):
                with closing(sqlite3.connect(self.db, timeout=0)) as other:
                    with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        other.execute("BEGIN IMMEDIATE")
                protected_restores.append(True)
            return original(path, raw)
        def winner():
            self.assertEqual(self.run_tx(competing)[0], 0)
        with self.race_before_writer(winner), patch.object(self.tx, "atomic_write_bytes", side_effect=checked_restore):
            code, reason = self.run_tx(subject)
        self.assertEqual(code, 1, reason)
        self.assertIn("POSTCONDITION", reason)
        self.assertEqual(protected_restores, [True])
        self.assertIn(b"TX-WINNER", self.findings.read_bytes())
        self.assertNotIn(b"TX-LOSER", self.findings.read_bytes()+self.certs.read_bytes())
        self.assertEqual(self.journal(subject)["state"], "ROLLED_BACK")
        self.assertTrue(self.pj.verify_shared_projection_manifest(self.root)[0])

    def test_two_applies_of_same_validated_journal_execute_operations_once(self):
        subject = self.prepare("TX-SAME")
        def other():
            code, reason = self.run_tx(subject)
            self.assertEqual(code, 0, reason)
        with self.race_before_writer(other), patch.object(self.tx, "apply_transaction_operations",
                wraps=self.tx.apply_transaction_operations) as operations:
            code, reason = self.run_tx(subject)
        self.assertEqual(code, 0, reason)
        self.assertEqual(operations.call_count, 1)
        self.assertIn("IDEMPOTENT=TRUE", reason)
        self.assertEqual(self.journal(subject)["state"], "COMMITTED")

    def test_changed_precondition_at_writer_has_no_applying_journal(self):
        check = self.root / "work/probe"
        check.parent.mkdir(parents=True, exist_ok=True)
        check.write_text("present", encoding="utf8")
        subject = self.prepare("TX-PRECOND", pre=["PATH_EXISTS:work/probe"])
        with self.race_before_writer(check.unlink):
            code, reason = self.run_tx(subject)
        self.assertEqual(code, 1, reason)
        self.assertIn("PRECONDITION", reason)
        self.assertEqual(self.journal(subject)["state"], "VALIDATED")
        self.assertNotIn(b"TX-PRECOND", self.findings.read_bytes())

    def test_reinstalled_old_validated_journal_cannot_repay_a_durable_commit(self):
        subject = self.prepare("TX-STALE-ID")
        path = self.tx.transaction_path(self.root, subject.transaction_id)
        validated = path.read_bytes()
        self.assertEqual(self.run_tx(subject)[0], 0)
        path.write_bytes(validated)
        with patch.object(self.tx, "apply_transaction_operations", side_effect=AssertionError("repaid commit")):
            code, reason = self.run_tx(subject)
        self.assertEqual(code, 1, reason)
        self.assertIn("TRANSACTION_DB_COMMIT_ALREADY_RECORDED", reason)
        self.assertIn(b"TX-STALE-ID", self.certs.read_bytes())

    def test_wrong_attempt_of_same_fence_rejected_before_journal(self):
        from store import connect
        from leases import ensure_fencing_schema
        subject = self.prepare("TX-FENCE")
        p = self.tx.transaction_path(self.root, subject.transaction_id)
        rec = self.journal(subject)
        rec.update(fencing_generation=2, attempt_id="previous")
        p.write_text(json.dumps(rec), encoding="utf8")
        with closing(connect(self.db, self.root)) as conn:
            ensure_fencing_schema(conn)
            conn.execute("INSERT INTO task_fencing(task_id,fencing_generation,current_attempt_id) VALUES(?,?,?)",
                         ("fixture",2,"current"))
        code, reason = self.run_tx(subject)
        self.assertEqual(code, 1, reason)
        self.assertIn("L4_TRANSACTION_FENCE_OR_ATTEMPT_CHANGED", reason)
        self.assertEqual(self.journal(subject)["state"], "VALIDATED")

    def test_commit_decision_recovers_crash_before_file_receipt_without_replay(self):
        subject = self.prepare("TX-DURABLE")
        receipt = self.root / "work/receipts/TX-DURABLE.receipt.json"
        original = self.tx.atomic_write_json
        def fail_receipt(path, data):
            if path == receipt:
                raise OSError("before first file receipt")
            return original(path, data)
        with patch.object(self.tx, "atomic_write_json", side_effect=fail_receipt):
            with self.assertRaisesRegex(OSError, "before first file receipt"):
                self.run_tx(subject)
        self.assertFalse(receipt.exists())
        self.assertEqual(self.journal(subject)["state"], "APPLYING")
        with patch.object(self.tx, "apply_transaction_operations", side_effect=AssertionError("unexpected replay")):
            recovery = self.tx.reconcile_transaction_recovery(self.root, self.db)
            self.assertEqual(recovery["committed"], 1)
            self.assertEqual(recovery["mismatches"], [])
            self.assertEqual(self.run_tx(subject)[0], 0)
        self.assertTrue(receipt.exists())
        self.assertIn(b"TX-DURABLE", self.findings.read_bytes())
        self.assertEqual(self.journal(subject)["state"], "COMMITTED")
        self.assertTrue(self.pj.verify_shared_projection_manifest(self.root)[0])

    @unittest.skipUnless(os.name == "nt", "genuine guarded L4 writer")
    def test_mixed_accept_then_upsert_can_replace_portfolio(self):
        import scoped_l4_read_snapshot_r122 as scope
        subject = self.prepare("TX-MIXED-ACCEPT-UPSERT")
        path = self.root / portfolio.PORTFOLIO
        contract = dict(asset_id="A", family="fixture", purpose="fixture", domain="test",
                        statement_track="CONDITIONAL", modules=["M"], declarations=["M.a"],
                        source_files=[], consumer_theorem_ids=[], dependency_asset_ids=[],
                        claim_status="CONTRACT_ONLY_NOT_CERTIFIED", counterexample_questions=["test"])
        path.write_text(json.dumps({"schema":"TRUSTED_BASE_PORTFOLIO_V1", "assets":[contract]}), encoding="utf-8")
        self.pj.write_shared_projection_manifest(self.root)
        rec = self.journal(subject)
        rec["expected_writes"] = [portfolio.CERTIFICATES, portfolio.PORTFOLIO]
        updated = dict(contract, purpose="changed after acceptance")
        rec["operations"] = [rec["operations"][-1], {"op":"UPSERT_BASE_CONTRACT","record":updated}]
        self.tx.transaction_path(self.root,subject.transaction_id).write_text(json.dumps(rec), encoding="utf-8")
        seen = []
        def proposal(root, payload):
            window = scope.current(root.resolve())
            with window.proposal_portfolio():
                rows, _ = portfolio._read_checked_portfolio(root)
                self.assertEqual(rows, [contract])
                self.assertIsNotNone(window.portfolio_file)
                seen.append(rows[0]["purpose"])
            return []
        with patch.object(basis_portfolio, "validate_acceptance_proposal", side_effect=proposal):
            code, output = self.run_tx(subject)
        self.assertEqual(code,0,output)
        self.assertEqual(seen,["fixture","fixture"])
        self.assertEqual(json.loads(path.read_bytes())["assets"], [updated])
        self.assertEqual(self.journal(subject)["state"], "COMMITTED")

    def test_uncommitted_sqlite_decision_restores_partial_mixed_files(self):
        subject = self.prepare("TX-INTERRUPTED")
        original = self.tx.meta_set
        def interrupt(conn, key, value):
            if key == self.tx._commit_decision_key(subject.transaction_id):
                raise KeyboardInterrupt("before SQLite commit")
            return original(conn, key, value)
        before = (self.findings.read_bytes(), self.certs.read_bytes())
        with patch.object(self.tx, "meta_set", side_effect=interrupt):
            with self.assertRaisesRegex(KeyboardInterrupt, "before SQLite commit"):
                self.run_tx(subject)
        self.assertEqual(self.journal(subject)["state"], "APPLYING")
        self.assertNotEqual((self.findings.read_bytes(), self.certs.read_bytes()), before)
        recovery = self.tx.reconcile_transaction_recovery(self.root, self.db)
        self.assertEqual(recovery["rolled_back"], 1)
        self.assertEqual(recovery["mismatches"], [])
        self.assertEqual((self.findings.read_bytes(), self.certs.read_bytes()), before)
        self.assertEqual(self.journal(subject)["state"], "ROLLED_BACK")



@unittest.skipUnless(os.name == "nt", "requires NTFS sharing and file identity")
class GuardedPortfolioTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ.get("R11_TEST_TMP_ROOT"))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.path = self.root / portfolio.PORTFOLIO
        self.path.parent.mkdir(parents=True)
        self.contract = {"asset_id": "A", "dependency_asset_ids": []}
        self.path.write_text(json.dumps({"assets": [self.contract]}), encoding="utf-8")

    @contextmanager
    def active(self):
        import scoped_l4_read_snapshot_r122 as scoped
        import scoped_leaf_producer_r12 as producer
        import performance_resource_scheduling_r122 as scheduling
        check = lambda: None
        owner = (self.root, "L4", "test-portfolio")
        with patch.object(scheduling._ACTIVE_LOCAL, "current", (owner, check), create=True):
            with producer.paid_l4_scope(self.root, owner[-1], check):
                with scoped.transaction_evaluation(self.root, "a" * 64, check_budget=check) as window:
                    yield window

    def test_shared_content_released_between_preflight_and_writer(self):
        alias = self.root / "alias.json"
        os.link(self.path, alias)
        with self.active() as window:
            for phase in range(2):
                with window.proposal_portfolio():
                    if phase == 0:
                        with patch.object(portfolio, "validate_portfolio", side_effect=lambda v: v["assets"]):
                            values, digest = portfolio._read_checked_portfolio(self.root)
                            self.assertEqual(values, [self.contract])
                        with self.assertRaises(OSError):
                            alias.write_bytes(b"changed")
                        with self.assertRaises(OSError):
                            self.path.replace(self.path.with_suffix(".moved"))
                    else:
                        self.assertNotEqual(window.portfolio_input(self.path)[1], digest)
                    with window.proposal_portfolio():
                        rows = window.contract_rows(self.contract)
                        rows[0]["asset_id"] = "mutated"
                    self.assertEqual(window.contract_rows(self.contract)[0], self.contract)
                self.assertIsNone(window.portfolio_file)
                self.contract["phase"] = phase + 1
                self.path.write_text(json.dumps({"assets":[self.contract]}), encoding="utf-8")
            self.assertEqual(window.stats["portfolio_content_reads"], 2)
            self.assertGreaterEqual(window.stats["portfolio_content_hits"], 4)

    def test_dirty_writable_mapping_refused_even_when_only_view_survives(self):
        import ctypes
        import msvcrt
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileMappingW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                              wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR]
        kernel.CreateFileMappingW.restype = wintypes.HANDLE
        kernel.MapViewOfFile.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                         wintypes.DWORD, ctypes.c_size_t]
        kernel.MapViewOfFile.restype = ctypes.c_void_p
        kernel.UnmapViewOfFile.argtypes = [ctypes.c_void_p]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        for keep in ("file", "section", "view"):
            with self.subTest(keep=keep), ExitStack() as stack:
                source = stack.enter_context(self.path.open("r+b"))
                section = kernel.CreateFileMappingW(msvcrt.get_osfhandle(source.fileno()), None, 4, 0, 0, None)
                self.assertTrue(section)
                if keep != "view":
                    stack.callback(kernel.CloseHandle, section)
                view = kernel.MapViewOfFile(section, 2, 0, 0, 0)
                self.assertTrue(view)
                stack.callback(kernel.UnmapViewOfFile, view)
                ctypes.c_ubyte.from_address(view).value = 32
                if keep != "file":
                    source.close()
                if keep == "view":
                    self.assertTrue(kernel.CloseHandle(section))
                with self.active() as window, window.proposal_portfolio():
                    with self.assertRaises(OSError) as refused:
                        window.portfolio_input(self.path)
                    self.assertEqual(refused.exception.winerror, 32)
                    self.assertIsNone(window.portfolio_file)

    def test_active_writer_wrong_name_and_scope_refused(self):
        with self.active() as window, window.proposal_portfolio():
            with self.path.open("r+b"):
                with self.assertRaises(OSError):
                    window.portfolio_input(self.path)
            self.assertTrue(window.portfolio_input(self.path))
            with self.assertRaisesRegex(ValueError, "NONCANONICAL_NAME"):
                window.portfolio_input(self.root / "alias.json")
            with patch.object(window.transaction_assets, "exact_owner", return_value=False):
                with self.assertRaisesRegex(ValueError, "OWNER_OR_PATH_CHANGED"):
                    window.portfolio_input(self.path)

    def test_requested_ids_only_prefetch_values_from_held_bytes(self):
        parent = {"asset_id": "B", "dependency_asset_ids": []}
        unrelated = {"asset_id": "C", "dependency_asset_ids": []}
        self.path.write_text(json.dumps({"assets":[self.contract,parent,unrelated]}), encoding="utf-8")
        with self.active() as window, window.proposal_portfolio():
            window.request_portfolio_ids(["A", "B"])
            self.assertEqual(window.contract_rows(self.contract), [self.contract])
            changed = {"asset_id":"B", "dependency_asset_ids":[], "wrong":"caller"}
            self.assertEqual(window.contract_rows(changed), [parent])
            self.assertEqual(window.stats["portfolio_parses"], 1)
            self.assertNotIn("C", window.contracts)
            window.contract_rows(unrelated)
            self.assertEqual(window.stats["portfolio_parses"], 2)

    def test_oversize_fallback_and_exception_release(self):
        import scoped_l4_read_snapshot_r122 as scoped
        with self.active() as window:
            with window.proposal_portfolio(), patch.object(scoped, "_MAX_PORTFOLIO_BYTES", 1):
                self.assertIsNone(window.portfolio_input(self.path))
                self.assertEqual(window.contract_rows(self.contract), [self.contract])
                self.path.write_bytes(self.path.read_bytes() + b" ")
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                with window.proposal_portfolio():
                    self.assertTrue(window.portfolio_input(self.path))
                    raise RuntimeError("interrupted")
            self.assertIsNone(window.portfolio_file)
            self.path.write_bytes(self.path.read_bytes() + b" ")

class RecoveryProjectionTests(unittest.TestCase):
    """Upper-reader tests use real strict JSON and an explicit byte-proof adapter."""

    def setUp(self):
        import generation_recovery
        import scoped_l4_read_snapshot_r122 as scoped
        self.recipe = generation_recovery
        self.scoped = scoped
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.directory = self.root/"work/r7fr/05a05a05a05a05a0"
        self.directory.mkdir(parents=True)
        self.phase = self.bound("p2.result.json", {"output_observation": {"modules": ["first"]}})
        self.result = self.bound("result.json", {"phases": [{}, {"result": self.phase}],
            "prepared": {"original_prepared_locator": {"id": 5}}})
        self.expected = ({"modules": ["first"]}, {"id": 5})
        self.stack.enter_context(patch("scoped_publication_setup_read_r122._headroom",return_value=True))
        self.w = self.stack.enter_context(scoped.transaction_evaluation(self.root, "one"))
        self.stack.enter_context(patch.object(self.w,"transaction_assets",create=True))
        self.adapter = self.stack.enter_context(patch.object(self.w,"recovery_receipt_digest",create=True,
            side_effect=lambda path, before, ref: hashlib.sha256(path.read_bytes()).hexdigest()))

    def bound(self, name, obj):
        p = self.directory/name
        raw = json.dumps(obj).encode()
        p.write_bytes(raw)
        return {"path": p.relative_to(self.root).as_posix(), "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest()}

    def read(self, root=None):
        return lineage._historical_output_fields(root or self.root,self.recipe,self.result)

    def test_fields_are_defensive_and_scope_local(self):
        first = self.read()
        self.assertEqual(first, self.expected)
        self.assertEqual(self.adapter.call_count, 0)
        first[0]["modules"].clear()
        warm = self.read()
        self.assertEqual(warm, self.expected)
        warm[1]["id"] = 9
        self.assertEqual(self.read(), self.expected)
        self.assertEqual(self.adapter.call_count, 4)
        with self.scoped.transaction_evaluation(self.root, "different") as other:
            self.assertEqual(self.read(),self.expected)
            self.assertEqual(getattr(other,"_r11_recovery_projection",{}).get("hits",0),0)
        self.assertEqual(self.adapter.call_count,4)
        self.stack.close()
        self.assertFalse(hasattr(self.w,"_r11_recovery_projection"))
        self.assertEqual(self.read(),self.expected)

    def test_no_paid_owner_uses_original_without_checking_optional_memory(self):
        with self.scoped.transaction_evaluation(self.root,"unqualified") as other, \
             patch("scoped_publication_setup_read_r122._headroom",side_effect=AssertionError("unexpected reserve")), \
             patch("zlib.compress",side_effect=AssertionError("unexpected codec")):
            self.assertIsNone(other.transaction_assets)
            self.assertEqual(self.read(), self.expected)
            self.assertFalse(hasattr(other,"_r11_recovery_projection"))
            self.assertEqual(self.adapter.call_count, 0)

    def test_warm_low_memory_uses_original_without_expanding(self):
        self.assertEqual(self.read(),self.expected)
        self.assertEqual(self.read(),self.expected)
        self.assertGreater(self.w._r11_recovery_projection["warm_working"],
                           self.w._r11_recovery_projection["bytes"])
        with patch("scoped_publication_setup_read_r122._headroom",return_value=False), \
             patch("zlib.decompressobj",side_effect=AssertionError("unexpected warm expansion")):
            self.assertEqual(self.read(),self.expected)
        self.assertEqual(self.w._r11_recovery_projection["hits"],1)
        self.assertEqual(self.read(),self.expected)

    def test_first_refusal_uses_original_changed_raw_refuses(self):
        self.assertEqual(self.read(),self.expected)
        self.adapter.side_effect=lambda *args: None
        self.assertEqual(self.read(),self.expected)
        path=self.root/self.phase["path"]
        t=path.stat()
        path.write_bytes(path.read_bytes().replace(b"first",b"other"))
        os.utime(path, ns=(t.st_atime_ns,t.st_mtime_ns))
        with self.assertRaisesRegex(ValueError,"BOUND_BYTES_CHANGED"):
            self.read()

    def test_warm_proof_loss_and_source_change_reach_writer(self):
        import transactions
        self.assertEqual(self.read(),self.expected)
        self.assertEqual(self.read(),self.expected)
        real = dict(lineage._RECOVERY_PROJECTION_READERS)
        with patch.dict(lineage._RECOVERY_PROJECTION_READERS,{"generation_recovery.py":"0"*64}):
            with self.assertRaisesRegex(ValueError,"READER_CHANGED"):
                transactions._l4_verify_window(self.w,"one")
        self.assertEqual(real,lineage._RECOVERY_PROJECTION_READERS)
        self.adapter.side_effect=lambda *args: None
        with self.assertRaisesRegex(ValueError,"WITNESS_LOST"):
            self.read()
        with self.assertRaisesRegex(ValueError,"WITNESS_LOST"):
            transactions._l4_verify_window(self.w,"one")

    def test_changed_bound_phase_and_corrupt_serialization_refuse(self):
        self.assertEqual(self.read(),self.expected)
        p=self.root/self.phase["path"]
        original=p.read_bytes()
        p.write_bytes(original.replace(b"first",b"other"))
        with self.assertRaisesRegex(ValueError,"RECEIPT_CHANGED"):
            self.read()
        p.write_bytes(original)
        with self.assertRaisesRegex(ValueError,"WITNESS_LOST"):
            self.read()
        with self.scoped.transaction_evaluation(self.root,"new") as fresh:
            with patch.object(fresh,"transaction_assets",create=True), \
                 patch.object(fresh,"recovery_receipt_digest",create=True,side_effect=self.adapter.side_effect):
                self.assertEqual(self.read(),self.expected)
                fresh._r11_recovery_projection["fields"]=b"corrupt"
                with self.assertRaisesRegex(ValueError,"CONTENT_CHANGED"):
                    self.read()


if __name__ == "__main__":
    unittest.main()
