"""Seven focused contract cases. Synthetic data is never native/kernel evidence.

Execution requires a separate exact Main grant and ARCH2_COVERAGE_TEST_ROOT in
the worker's own fixture directory. No compiler or subprocess is started here.
"""
from __future__ import annotations
from contextlib import closing
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

import arch2_coverage as coverage


def h(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":")).encode()).hexdigest()


def name_id(name):
    return h({"codec": "LEAN_NAME_COMPONENTS_V1", "components": name})


def fake_ref(path, value):
    raw = value.encode()
    return {"path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class MixedFixture:
    """Three modules including empty; seven local declarations and one external."""
    def __init__(self):
        modules = ["FinitePGroups", "FinitePGroups.Empty", "FinitePGroups.Δ"]
        self.modules = modules
        self.sources = [{"module": m, **fake_ref(m.replace(".", "/") + ".lean", m)}
                        for m in modules]
        self.graph = {
            "targets": [modules[0]], "root_modules": modules, "covered_modules": modules,
            "graph_vector": [{"module": m, "imports": modules[1:] if m == modules[0] else []}
                             for m in modules],
            "target_closures": [{"target": modules[0],
                                "local_dependency_closure_including_target": modules}],
        }
        self.scope = coverage._make_scope({"target": "SYNTHETIC_FULL_SCOPE"}, self.sources,
                                         modules, [modules[0]], self.graph)
        self.subject = h({"fixture": "not an actual collector"})
        self.nodes = {}
        self.root = self.add([["str", "FinitePGroups"], ["str", "正理"]], modules[0],
                             "theorem", proof=True)
        self.predicate = self.add([["str", "FinitePGroups"], ["str", "statement"]],
                                  modules[0], "definition", returns_prop=True)
        self.data = self.add([["str", "FinitePGroups"], ["str", "historyText"]],
                             modules[0], "definition", data=True)
        self.private = self.add([["str", "_private"], ["str", "Δ"], ["num", 7],
                                 ["str", "λ-support"]], modules[2], "definition")
        self.inductive = self.add([["str", "FinitePGroups"], ["str", "C"]],
                                  modules[2], "inductive", body=False)
        self.constructor = self.add([["str", "FinitePGroups"], ["str", "C"], ["str", "mk"]],
                                    modules[2], "constructor", body=False)
        self.support = self.add([["str", "FinitePGroups"], ["str", "support"]],
                                modules[2], "definition")
        self.external = self.add([["str", "Mathlib"], ["str", "instance"]],
                                 "Mathlib.Synthetic", "definition", origin="EXTERNAL")
        self.nodes[self.inductive]["structure"] = {
            "kind": "INDUCTIVE", "mutuals": [self.inductive], "constructors": [self.constructor]}
        self.nodes[self.inductive]["structural_constants"] = sorted([self.inductive, self.constructor])
        self.nodes[self.constructor]["structure"] = {
            "kind": "CONSTRUCTOR", "inductive": self.inductive}
        self.nodes[self.constructor]["structural_constants"] = sorted([self.inductive, self.constructor])
        self.nodes[self.root]["type_constants"] = sorted([self.predicate, self.external])
        self.nodes[self.root]["body_constants"] = [self.private]
        self.nodes[self.private]["body_constants"] = sorted([self.private, self.support, self.constructor])
        self.policy = {
            "schema": coverage.POLICY_SCHEMA, "policy_id": "SYNTHETIC-NOT-APPROVED",
            "target": self.scope["profile"]["target"],
            "module_scope_sha256": self.scope["scope_sha256"],
            "generation": {
                "schema": "BASIS_GENERATION_DESCRIPTOR_V2", "producer_kind": "LAKE_GENERATION_RECOVERY",
                "origin_generation_build_id": "B-origin", "producer_build_id": "B-current",
                "producer_content_key": "1"*64, "producer_result": {"bytes": 1, "sha256": "2"*64},
                "producer_event": {"event_id": 1, "payload_sha256": "3"*64},
                "derived_config_sha256": "4"*64,
            },
            "collector_approval": fake_ref(coverage.MAIN_PREFIX+"fixture-approval.json", "{}"),
            "accepted_axioms": sorted(coverage.STANDARD_AXIOM_NAMES), "kernel_primitives": [],
            "dispositions": [
                {"id": self.data, "role": "DATA_ONLY", "source": self.nodes[self.data]["source"],
                 "body_sha256": h(self.nodes[self.data]["body"])}
            ],
            "ordinary_trust": sorted(coverage.TRUST_ASSUMPTIONS), "require_complete_trace": False,
        }
        self.population = self.make_population()
        self.edges = self.make_edges()

    def add(self, name, module, kind, *, proof=False, returns_prop=False,
            data=False, body=True, origin="LOCAL"):
        key = name_id(name)
        source = next((r for r in self.sources if r["module"] == module), None)
        source = ({k: source[k] for k in ("path", "bytes", "sha256")} if source
                  else fake_ref(".lake/packages/mathlib/Mathlib/Synthetic.lean", "source"))
        self.nodes[key] = {
            "id": key, "name": name, "display": "synthetic display is not name authority",
            "module": module, "origin": origin, "kind": kind,
            "type": {"text": "SYNTHETIC TYPE", "expr": "SYNTHETIC TYPE EXPR"},
            "body": {"text": "SYNTHETIC BODY", "expr": "SYNTHETIC BODY EXPR"} if body else None,
            "type_is_proof": proof, "type_returns_prop": returns_prop, "type_is_data": data,
            "type_constants": [], "body_constants": [], "structural_constants": [],
            "structure": None if kind in {"inductive", "constructor", "recursor"} else {"kind": "NONE"},
            "safety": {"is_unsafe": False, "is_partial": False,
                       "definition_safety": "safe" if kind == "definition" else None},
            "recursive_axioms": [],
            "checked": True, "source": source,
            "artifact": fake_ref("synthetic/"+h(module)+".olean", module),
        }
        return key

    def make_population(self):
        rows = []
        all_local = []
        for module in self.modules:
            names = sorted(k for k, v in self.nodes.items()
                           if v["origin"] == "LOCAL" and v["module"] == module)
            rows.append({"module": module, "names": names, "count": len(names), "names_sha256": h(names)})
            all_local.extend(names)
        return {"schema": "ARCH2_ACTUAL_POPULATION_V2", "subject_sha256": self.subject,
                "name_codec": "LEAN_NAME_COMPONENTS_V1", "modules": rows,
                "all_local_names_sha256": h(sorted(all_local))}

    def make_edges(self):
        return {k: {"id": k, "type": copy.deepcopy(v["type_constants"]),
                    "body": copy.deepcopy(v["body_constants"]),
                    "structure": copy.deepcopy(v["structural_constants"])} for k, v in self.nodes.items()}

    def raw(self):
        decls = [self.nodes[k] for k in sorted(self.nodes)]
        edges = [self.edges[k] for k in sorted(self.edges)]
        end = {
            "schema": "ARCH2_ACTUAL_INVENTORY_COMPLETE_V2", "subject_sha256": self.subject,
            "population_sha256": h(self.population), "declarations_sha256": h(decls),
            "edges_sha256": h(edges), "declaration_count": len(decls),
        }
        values = [(coverage.POPULATION_PREFIX, self.population)]
        values.extend((coverage.DECLARATION_PREFIX, row) for row in decls)
        values.extend((coverage.EDGE_PREFIX, row) for row in edges)
        values.append((coverage.COMPLETE_PREFIX, end))
        return "\n".join(prefix + json.dumps(row, ensure_ascii=False, sort_keys=True)
                         for prefix, row in values) + "\n"

    def decoded(self):
        return coverage.decode_complete_declaration_inventory(self.raw(), self.scope, self.subject)

    def reduction(self, *, verified=None, checker=None, trace=False):
        return coverage._partition_and_close(
            self.scope, self.policy, self.decoded(),
            set(self.nodes) if verified is None else verified,
            set(self.modules) if checker is None else checker, trace)


class CoverageContractTests(unittest.TestCase):
    def fixture_dir(self):
        root = Path(os.environ["ARCH2_COVERAGE_TEST_ROOT"]).resolve()
        self.assertTrue(root.is_dir(), "The authorized runner creates its own exact fixture root.")
        temporary = tempfile.TemporaryDirectory(prefix="case-", dir=root)
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    def assert_no_qualification(self, result):
        for field in ("runtime_qualified", "baseline_qualified", "ARCH2"):
            self.assertIs(result[field], False)
        self.assertEqual(result["proof_kind"], "NONE")

    def test_C1_complete_mixed_population_and_fixed_paid_scope(self):
        fixture = MixedFixture()
        coverage._policy_shape(fixture.policy, fixture.scope)
        result = fixture.reduction()
        self.assertEqual(result["actual_local_declaration_count"], 7)
        self.assertEqual(result["actual_declaration_count_including_external"], 8)
        self.assertEqual(result["contract_eligible_roots"], [fixture.root])
        by_id = {r["id"]: r for r in result["partition"]}
        self.assertEqual(by_id[fixture.predicate]["role"], "STATEMENT_ONLY")
        self.assertEqual(by_id[fixture.data]["role"], "DATA_ONLY")
        self.assertEqual(by_id[fixture.constructor]["role"], "DEFINITION_OR_KERNEL_SUPPORT")
        self.assertEqual(by_id[fixture.private]["name"][-1], ["str", "λ-support"])
        self.assertEqual(fixture.population["modules"][1]["count"], 0)
        self.assert_no_qualification(result)
        # Only four frozen JSON metadata copies, never production source files.
        inputs = json.loads(Path(os.environ["ARCH2_COVERAGE_TEST_METADATA"]).read_text(encoding="utf-8"))
        plan = json.loads(Path(inputs["plan"]).read_bytes())
        graph = json.loads(Path(inputs["graph"]).read_bytes())
        vector = json.loads(Path(inputs["vector"]).read_bytes())
        profile = json.loads(Path(inputs["profile"]).read_bytes())
        targets = [x["target"] for x in plan["initial_once_only_validation"]["selected_targets"]]
        scope = coverage._make_scope(profile, vector["sources"],
                                     plan["established_coverage"]["root_modules"], targets, graph)
        self.assertEqual(len(scope["module_order"]), 653)
        self.assertEqual(len(scope["root_modules"]), 354)
        self.assertEqual(len(scope["unreached_modules"]), 299)
        self.assertEqual(len(scope["ordered_targets"]), 164)
        self.assertEqual(scope["ordered_targets"][0], "FinitePGroups")
        self.assertIsNone(scope["declaration_count"])
        self.assertIsNone(scope["proof_count"])
        self.assertEqual(scope["source_vector_sha256"], vector["canonical_json_sha256"])
        self.assertEqual(scope["import_graph_sha256"], graph["import_graph_sha256"])

    def test_C2_rehashed_omissions_and_unindexed_raw_rebinding(self):
        fixture = MixedFixture()
        self.assertEqual(fixture.reduction()["contract_eligible_roots"], [fixture.root])
        for mode in ("empty_module", "private_declaration"):
            with self.subTest(mode=mode):
                changed = copy.deepcopy(fixture)
                if mode == "empty_module":
                    changed.population["modules"].pop(1)
                else:
                    del changed.nodes[changed.private]
                    del changed.edges[changed.private]
                # All outer completion digests are recomputed by raw().
                with self.assertRaises(coverage.CoverageError):
                    changed.decoded()
        root = self.fixture_dir()
        original = fixture.raw().encode()
        path = root/"raw.json"
        path.write_bytes(original)
        sealed = {"path": "raw.json", "bytes": len(original),
                  "sha256": hashlib.sha256(original).hexdigest()}
        changed = copy.deepcopy(fixture)
        del changed.nodes[changed.private]
        del changed.edges[changed.private]
        changed.nodes[changed.root]["body_constants"] = []
        changed.edges = changed.make_edges()
        changed.population = changed.make_population()
        altered = changed.raw().encode()
        path.write_bytes(altered)
        with self.assertRaisesRegex(coverage.CoverageError, "CURRENT_BYTES_CHANGED"):
            coverage._read_ref(root, sealed)
        rebound = {"path": "raw.json", "bytes": len(altered),
                   "sha256": hashlib.sha256(altered).hexdigest()}
        entry = {"executions": [{"evidence": sealed,
                  "acceptance": fake_ref(coverage.MAIN_PREFIX+"accepted.json", "{}")}]}
        with self.assertRaisesRegex(coverage.CoverageError, "ACTUAL_EXECUTION_NOT_ACCEPTED"):
            coverage._execution(root, entry, {}, {}, rebound)

    def test_C3_type_body_instance_external_edges_and_support_cycles(self):
        fixture = MixedFixture()
        self.assertEqual(fixture.reduction()["proof_debts"], [])
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.root]["type_constants"].remove(changed.external)
        with self.assertRaisesRegex(coverage.CoverageError, "EXPR_EDGE_MISMATCH"):
            changed.decoded()
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.root]["body_constants"] = []
        with self.assertRaisesRegex(coverage.CoverageError, "EXPR_EDGE_MISMATCH"):
            changed.decoded()
        changed = copy.deepcopy(fixture)
        del changed.nodes[changed.external]
        del changed.edges[changed.external]
        result = changed.reduction()
        self.assertEqual(result["contract_eligible_roots"], [])
        self.assertIn("MISSING_CONSTANT:"+fixture.external, result["proof_debts"][0]["reasons"])
        result = fixture.reduction(verified=set(fixture.nodes)-{fixture.external})
        self.assertIn("CURRENT_SOURCE_ARTIFACT_LINEAGE:"+fixture.external,
                      result["proof_debts"][0]["reasons"])
        # Actual structural fields remain distinct from body=None. This fixture
        # includes an edge reachable only through a recursor rule RHS.
        structured = MixedFixture()
        recursor = structured.add([["str", "FinitePGroups"], ["str", "C"], ["str", "rec"]],
                                   structured.modules[2], "recursor", body=False)
        rule_only = structured.add([["str", "Mathlib"], ["str", "ruleOnly"]],
                                    "Mathlib.Synthetic", "definition", origin="EXTERNAL")
        structured.nodes[recursor]["structure"] = {
            "kind": "RECURSOR", "mutuals": [structured.inductive], "rules": [{
                "constructor": structured.constructor, "fields": 1,
                "rhs": {"text": "SYNTHETIC RULE RHS", "expr": "SYNTHETIC RULE EXPR"},
                "rhs_constants": [rule_only]}]}
        structured.nodes[recursor]["structural_constants"] = sorted(
            [structured.inductive, structured.constructor, rule_only])
        structured.nodes[structured.root]["body_constants"] = sorted([structured.private, recursor])
        structured.population = structured.make_population()
        structured.edges = structured.make_edges()
        positive = structured.reduction()
        self.assertEqual(positive["contract_eligible_roots"], [structured.root])
        self.assertIsNone(structured.nodes[recursor]["body"])
        changed = copy.deepcopy(structured)
        changed.nodes[recursor]["structure"]["rules"][0]["rhs_constants"] = []
        with self.assertRaisesRegex(coverage.CoverageError, "STRUCTURAL_EDGE_MISMATCH"):
            changed.decoded()
        changed.nodes[recursor]["structural_constants"].remove(rule_only)
        with self.assertRaisesRegex(coverage.CoverageError, "EXPR_EDGE_MISMATCH"):
            changed.decoded()
        changed = copy.deepcopy(structured)
        del changed.nodes[rule_only]
        del changed.edges[rule_only]
        self.assertIn("MISSING_CONSTANT:"+rule_only, changed.reduction()["proof_debts"][0]["reasons"])
        changed = copy.deepcopy(structured)
        changed.nodes[recursor]["structure"] = None
        changed.nodes[recursor]["structural_constants"] = []
        changed.edges = changed.make_edges()
        self.assertIn("STRUCTURE_UNOBSERVED:"+recursor, changed.reduction()["proof_debts"][0]["reasons"])
        # DefinitionVal.all is user mutual-block metadata, not invented term edges.
        # Recursive definition support is deliberately retained in the positive fixture.
        self.assert_no_qualification(result)

    def test_C4_statement_data_promotion_and_legitimate_predicate_use(self):
        fixture = MixedFixture()
        result = fixture.reduction()
        self.assertEqual(result["contract_eligible_roots"], [fixture.root])
        self.assertNotIn(fixture.predicate, result["proof_candidate_roots"])
        self.assertNotIn(fixture.data, result["proof_candidate_roots"])
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.predicate]["type_is_proof"] = True
        with self.assertRaisesRegex(coverage.CoverageError, "CONTRADICTORY_TYPE_ROLES"):
            changed.decoded()
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.data]["type_is_data"] = False
        with self.assertRaisesRegex(coverage.CoverageError, "DATA_DISPOSITION_TYPE_MISMATCH"):
            changed.reduction()
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.root]["type_is_proof"] = False
        with self.assertRaisesRegex(coverage.CoverageError, "THEOREM_TYPE_ROLE_CONTRADICTION"):
            changed.decoded()
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.data]["claimed_role"] = "PROOF_CANDIDATE"
        with self.assertRaisesRegex(coverage.CoverageError, "DECLARATION_FIELDS"):
            changed.decoded()

        # A proof-valued definition retains its actual proof role independently
        # of whether safety permits eligibility; body presence is insufficient.
        for state, unsafe, partial, reason in (
                ("safe", False, False, None),
                ("unsafe", True, False, "UNSAFE_DECLARATION"),
                ("partial", False, True, "PARTIAL_DECLARATION"),
                (None, None, False, "SAFETY_UNOBSERVED")):
            with self.subTest(safety=state):
                changed = copy.deepcopy(fixture)
                changed.nodes[changed.private]["type_is_proof"] = True
                changed.nodes[changed.private]["safety"] = {
                    "definition_safety": state, "is_unsafe": unsafe, "is_partial": partial}
                actual = changed.reduction()
                self.assertIn(changed.private, actual["proof_candidate_roots"])
                if reason is None:
                    self.assertIn(changed.private, actual["contract_eligible_roots"])
                    self.assertIn(changed.root, actual["contract_eligible_roots"])
                else:
                    self.assertEqual(actual["contract_eligible_roots"], [])
                    for debt in actual["proof_debts"]:
                        self.assertIn(reason+":"+changed.private, debt["reasons"])
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.root]["safety"]["is_unsafe"] = True
        with self.assertRaisesRegex(coverage.CoverageError, "PINNED_SAFE_KIND_CONTRADICTION"):
            changed.decoded()
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.private]["safety"]["definition_safety"] = "unsafe"
        with self.assertRaisesRegex(coverage.CoverageError, "DEFINITION_SAFETY_CONTRADICTION"):
            changed.decoded()
        legacy_raw = fixture.raw().replace("FPG_ARCH2_POPULATION_V2 ", "FPG_ARCH2_POPULATION_V1 ")
        with self.assertRaisesRegex(coverage.CoverageError, "UNKNOWN_RAW_RECORD"):
            coverage.decode_complete_declaration_inventory(legacy_raw, fixture.scope, fixture.subject)

    def test_C5_cross_profile_job_current_bytes_and_actor_only_policy(self):
        fixture = MixedFixture()
        changed_scope = copy.deepcopy(fixture.scope)
        changed_scope["profile"]["target"] = "ANOTHER_REGISTERED_PROFILE"
        changed_scope["scope_sha256"] = h({k: v for k, v in changed_scope.items() if k != "scope_sha256"})
        with self.assertRaisesRegex(coverage.CoverageError, "POLICY_CURRENT_SCOPE"):
            coverage._policy_shape(fixture.policy, changed_scope)
        context = {"subject": {"policy": "same", "producer": "same"},
                   "subject_sha256": h({"policy": "same", "producer": "same"})}
        first = coverage._execution_context(context, {"build_id": "B-first"})
        second = coverage._execution_context(context, {"build_id": "B-second"})
        self.assertNotEqual(first["subject_sha256"], second["subject_sha256"])
        with self.assertRaisesRegex(coverage.CoverageError, "POPULATION_SUBJECT"):
            coverage.decode_complete_declaration_inventory(fixture.raw(), fixture.scope,
                                                           second["subject_sha256"])
        root = self.fixture_dir()
        file = root/"source.txt"
        file.write_text("before", encoding="utf-8")
        reference = coverage._binding(root, "source.txt")
        self.assertEqual(coverage._read_ref(root, reference), b"before")
        file.write_text("after", encoding="utf-8")
        with self.assertRaisesRegex(coverage.CoverageError, "CURRENT_BYTES_CHANGED"):
            coverage._read_ref(root, reference)
        index = root/coverage.INDEX_PATH
        index.parent.mkdir(parents=True)
        index.write_text(json.dumps({"schema": "ARCH2_MAIN_APPROVAL_INDEX_V1", "policies": []}))
        false_policy = root/"fake.json"
        false_policy.write_text(json.dumps({"actor": "main", "decision": "APPROVED"}))
        reference = coverage._binding(root, "fake.json")
        # Refusal precedes any project import or current producer read.
        with self.assertRaisesRegex(coverage.CoverageError, "POLICY_NOT_INDEXED_BY_MAIN"):
            coverage.load_exact_coverage_policy(root, reference)

        # Being a real existing kind is not a full-purpose approval. A pilot
        # acceptance, even at Main's controlled fixture path, fails before DB use.
        acceptance_path = coverage.MAIN_PREFIX+"pilot-execution.json"
        acceptance = {
            "schema": "ARCH2_MAIN_EXECUTION_ACCEPTANCE_V1",
            "decision": "ACCEPTED_RAW_COVERAGE_EXECUTION", "purpose": "EXISTING_26_QUERY_PILOT",
            "policy": reference, "collector_approval": fixture.policy["collector_approval"],
            "scope_sha256": fixture.scope["scope_sha256"], "input_subject_sha256": fixture.subject,
            "evidence": reference,
            "admission": {"build_kind": "BASIS_REPLAY"}, "event": {},
        }
        (root/acceptance_path).write_text(json.dumps(acceptance))
        accepted_ref = coverage._binding(root, acceptance_path)
        fake_entry = {"executions": [{"evidence": reference, "acceptance": accepted_ref}]}
        with self.assertRaisesRegex(coverage.CoverageError, "EXECUTION_ACCEPTANCE_SUBJECT"):
            coverage._execution(root, fake_entry,
                                {"policy": fixture.policy, "scope": fixture.scope},
                                reference, reference)

    def test_C6_ordinary_and_optional_stronger_policy(self):
        fixture = MixedFixture()
        ordinary = fixture.reduction(trace=False)
        self.assertEqual(ordinary["contract_eligible_roots"], [fixture.root])
        fixture.policy["require_complete_trace"] = True
        strong = fixture.reduction(trace=False)
        self.assertEqual(strong["contract_eligible_roots"], [])
        self.assertIn("REQUIRED_COMPLETE_TRACE_UNPAID", strong["proof_debts"][0]["reasons"])
        # This pure semantic positive is not an actual trace or public certificate.
        synthetic_trace = fixture.reduction(trace=True)
        self.assertEqual(synthetic_trace["contract_eligible_roots"], [fixture.root])
        for value in (ordinary, strong, synthetic_trace):
            self.assert_no_qualification(value)

    def test_C7_unknown_nonzero_and_unapproved_recursive_axiom(self):
        fixture = MixedFixture()
        changed = copy.deepcopy(fixture)
        changed.nodes[changed.root]["recursive_axioms"] = [name_id([["str", "sorryAx"]])]
        result = changed.reduction()
        self.assertEqual(result["contract_eligible_roots"], [])
        self.assertTrue(any(x.startswith("UNAPPROVED_RECURSIVE_AXIOM:")
                            for x in result["proof_debts"][0]["reasons"]))
        unknown = fixture.reduction(checker=set())
        self.assertTrue(any(x.startswith("CURRENT_CHECKER:")
                            for x in unknown["proof_debts"][0]["reasons"]))
        root = self.fixture_dir()
        db = root/".coord"/"state.sqlite"
        db.parent.mkdir()
        fingerprint = json.dumps({"schema": "SYNTHETIC_LEAN_FILE_INPUT", "source": "fixture"},
                                 sort_keys=True, separators=(",", ":"))
        admission = {
            "build_id": "B-fixture", "task_id": "TASK-fixture", "run_id": "RUN-fixture",
            "build_kind": "LEAN_FILE", "validated_target": "fixture.lean",
            "command_origin": "MAIN_CANONICAL_BUILDER", "source_request_id": "REQ-fixture",
            "source_request_sha256": "1"*64, "source_fingerprint": "2"*64,
            "content_key": h(json.loads(fingerprint)), "content_fingerprint": fingerprint,
            "class": "B1", "resource_class": "B1", "command": ["lake", "env", "lean", "fixture.lean"],
        }
        payload = json.dumps({"exit_code": 0, "stale_input": False,
                              "content_key": admission["content_key"],
                              "content_fingerprint": fingerprint}, sort_keys=True)
        event = {"event_id": 1, "payload_sha256": hashlib.sha256(payload.encode()).hexdigest()}
        values = {k: v for k, v in admission.items() if k != "command"}
        values.update(state="DONE", exit_code=0, tokens=0, worker_id="", lease_id="",
                      provenance_status="MAIN_STRUCTURED_VALIDATED", started_at="start",
                      finished_at="finish", cmd=json.dumps(admission["command"]))
        columns = list(values)
        types = {k: "INTEGER" if k in {"exit_code", "tokens"} else "TEXT" for k in columns}
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("CREATE TABLE builds ("+",".join('"'+k+'" '+types[k] for k in columns)+")")
            conn.execute("CREATE TABLE events (event_id INTEGER,build_id TEXT,event_type TEXT,"
                         "task_id TEXT,run_id TEXT,payload TEXT)")
            conn.execute("INSERT INTO builds VALUES ("+",".join("?" for _ in columns)+")",
                         [values[k] for k in columns])
            conn.execute("INSERT INTO events VALUES (1,?,'BUILD_PASS',?,?,?)",
                         (admission["build_id"], admission["task_id"], admission["run_id"], payload))
        self.assertEqual(coverage._main_job(root, admission, event)["row"]["exit_code"], 0)
        # Vocabulary only: the existing BASIS_REPLAY kind is not forbidden.
        # This private row check grants no collector/purpose/public acceptance.
        replay_admission = copy.deepcopy(admission)
        replay_admission["build_kind"] = "BASIS_REPLAY"
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE builds SET build_kind='BASIS_REPLAY'")
        self.assertEqual(coverage._main_job(root, replay_admission, event)["row"]["exit_code"], 0)
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE builds SET build_kind='LEAN_FILE'")
        invented = copy.deepcopy(admission)
        invented["build_kind"] = "ARCH2_COVERAGE"
        with self.assertRaisesRegex(coverage.CoverageError, "REAL_EXISTING_ADMISSION_REQUIRED"):
            coverage._main_job(root, invented, event)
        for code in (None, 1):
            with self.subTest(actual_exit=code):
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE builds SET exit_code=?", (code,))
                with self.assertRaisesRegex(coverage.CoverageError, "MAIN_JOB_NOT_DONE_ZERO"):
                    coverage._main_job(root, admission, event)
        self.assert_no_qualification(result)
