"""Bounded adapter tests, not native Lean or mathematical certification evidence.

Only the original OS/Job execution and publication validator are explicit unit
seams. File hashes, the producer's Main/authority SQLite joins, the new schema
dispatch and adapter rejection paths use their production function bodies.
The SQLite fixture is :memory:; no production database is copied or opened.
"""
from __future__ import annotations
import basis_inventory as contracts

import ast
from contextlib import closing, contextmanager, ExitStack
import copy
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_input_manifest as inputs
import lineage_evidence as lineage_owner
import metadata_observer_inputs as capsule_owner
import scoped_leaf_producer_r12 as native_leaf
import native_data_contracts as data_contracts
import leaf_command_profile as commands
import leaf_compilation_evidence as publication_contract
from protected_math_records import protected_json
import archived_review_authority as review_authority

HERE = Path(__file__).resolve().parent
MODULE = "FinitePGroups.Fixture"
EXPORTS = [MODULE + ".definition", MODULE + ".value"]
ROOTS = ("lean-toolchain", "lake-manifest.json", "lakefile.toml")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def extract(filename, names, env):
    nodes = ast.parse((HERE / filename).read_text(encoding="utf-8-sig")).body
    selected = [n for n in nodes if isinstance(n, ast.FunctionDef) and n.name in names]
    if {n.name for n in selected} != set(names):
        raise AssertionError("missing production function")
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(HERE / filename), "exec"), env)
    return env


def exact(value, fields, label):
    need(type(value) is dict and set(value) == fields, label)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class PrivateFiles(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="current-native-asset-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def write(self, name, data):
        raw = inputs.canonical(data) if not isinstance(data, bytes) else data
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return inputs.root_reference(self.root, path)


class DescriptorVersionTests(PrivateFiles):
    def setUp(self):
        super().setUp()
        # These contracts are pure: exercise the real shared owner rather than
        # AST-loading a consumer alias or substituting its name grammar.
        self.env = {"selected": contracts.current_leaf_selected,
                    "reference": contracts.current_leaf_reference,
                    "descriptor": contracts.current_leaf_descriptor}
        self.old = {"schema": "CURRENT_LOCAL_MODULE_PRODUCER_SET_V1",
            "historical_anchor": self.write("work/session/R11-20261117/main/old.json", {"fixture": True}),
            "producer_modules": {MODULE: {"build_id": "B-old", "output":
                self.write(".coord/build_exit/B-old.module.outputs.json", {"old": True})}},
            "declaration_origins": {name: MODULE for name in EXPORTS},
            "query_sha256": digest({"modules": [MODULE], "declarations": EXPORTS,
                "declaration_origins": {name: MODULE for name in EXPORTS}})}
        self.new = copy.deepcopy(self.old)
        self.new["schema"] = "CURRENT_LOCAL_MODULE_PRODUCER_SET_V2"
        self.new["producer_modules"][MODULE] = {"build_id": "B-new",
            "producer_snapshot": self.write("work/session/fixture/producer.json", {"actual": "fixture"})}

    def contract(self, descriptor):
        return {"artifact_generation": descriptor, "modules": [MODULE], "declarations": EXPORTS}

    def validate(self, descriptor):
        return self.env["descriptor"](self.contract(descriptor))

    def test_original_descriptor_roundtrip_is_unchanged(self):
        before = copy.deepcopy(self.old)
        self.assertEqual(self.validate(self.old), before)

    def test_v1_does_not_admit_v2_capsule_fields(self):
        self.new["schema"] = self.old["schema"]
        with self.assertRaisesRegex(ValueError, "MODULE_PRODUCER_REFERENCE"):
            self.validate(self.new)

    def test_v2_explicit_capsule_and_digest_are_accepted_structurally(self):
        self.assertEqual(self.validate(self.new), self.new)

    def test_v2_caller_paid_bit_is_not_a_contract_field(self):
        self.new["producer_modules"][MODULE]["mathematical_acceptance"] = True
        with self.assertRaisesRegex(ValueError, "PUBLISHED_MODULE_PRODUCER_REFERENCE"):
            self.validate(self.new)

    def test_v2_dispatch_reuses_descriptor_and_not_recovery_generation(self):
        called = []
        def descriptor(contract):
            called.append(contract)
            return self.validate(contract["artifact_generation"])
        with patch.object(contracts, "current_leaf_descriptor", side_effect=descriptor):
            result = contracts._descriptor_structure(self.contract(self.new))
        self.assertEqual(result, self.new)
        self.assertEqual(len(called), 1)


class PublishedProducerTests(PrivateFiles):
    def setUp(self):
        super().setUp()
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,agent,build_id,task_id,run_id,payload)")
        self.conn.execute("CREATE TABLE tasks(task_id PRIMARY KEY,jsonl_raw)")
        source = self.write("FinitePGroups/Fixture.lean", b"def fixture : Nat := 1\n")
        roots = [self.write(path, path.encode()) for path in ROOTS]
        profile = {"target": MODULE, "source": source, "toolchain": {"pinned": "fixture", "tools": {}}}
        before = self.write(".coord/build_exit/B-new.explicit.before.json",
            {"schema": "LEAN_EXPLICIT_SETUP_BEFORE_V1", "profile": profile})
        output = self.write(".coord/build_exit/B-new.explicit.outputs.json", {"profile": profile,
            "source_snapshot": self.write(".coord/build_exit/B-new.explicit.source.lean", b"def fixture : Nat := 1\n")})
        olean = self.write(".lake/build/lib/lean/FinitePGroups/Fixture.olean", b"private unexecuted unit fixture")
        module = {"recipe": "LEAN_EXPLICIT_SETUP_COMMAND_V1", "current": True,
            "origin_observation": "NEW_TARGET_OUTPUT", "source_artifact_assurance": "NEW_OUTPUT_OF_SOURCE_BOUND_MODULE_BUILD",
            "mathematical_acceptance": False, "source": source, "before": before, "binding": output,
            "publication": self.write(".coord/build_exit/B-new.explicit.publication.json", {"fixture": True}),
            "setup_snapshot": self.write("work/session/fixture/setup.json", {}),
            "outputs": {"olean": {"state": "PRESENT", "binding": olean}}}
        resource_ref = self.write(".coord/build_exit/B-new.resources.json", {"fixture": True})
        stdout = self.write(".coord/build_exit/B-new.stdout", b"unit fixture; no Lean execution\n")
        metadata_ref = self.write(".coord/build_exit/B-new.metadata.json", {"subject": {"inputs_before": roots},
            "stdout": stdout, "owned_job": {"resources": resource_ref}})
        terminal = {"terminal": True, "inputs_current": True, "child_returncode": 0,
            "module_artifact_observation": module, "metadata_path": metadata_ref["path"],
            "verified_metadata": metadata_ref, "verified_stdout": stdout,
            "resource_observation": {"binding": resource_ref},
            **{k: self.write(".coord/build_exit/B-new." + k + ".json", {"fixture": k})
               for k in ("original_wait", "main_ack", "main_job_closure")}}
        self.row = {"build_id": "B-new", "task_id": "TASK-fixture", "run_id": "RUN-fixture",
            "class": "B2", "build_kind": "LAKE_MODULE", "state": "DONE", "exit_code": 0,
            "validated_target": MODULE, "source_fingerprint": source["sha256"],
            "worker_id": "", "lease_id": ""}
        # Explicit private governance closure required by the current reader.
        # These records remain synthetic; the native identity boundary is the
        # existing declared fixture seam below, not a claimed original process.
        job = {key: self.row[key] for key in
               ("build_id", "task_id", "run_id", "worker_id", "lease_id", "source_fingerprint")}
        context_ref = self.write(".coord/build_exit/B-new.ordinary.context.json", {"fixture": "context"})
        terminal_ref = self.write(".coord/build_exit/B-new.owned.main.resource.terminal.json", {
            "schema": "OWNED_JOB_MAIN_RESOURCE_TERMINAL_V1", "job": job, "context": context_ref,
            "inputs_after": roots, "proof_kind": "NONE", "mathematical_pass": False})
        terminal["controller"] = self.write(".coord/build_exit/B-new.ordinary.controller.json", {
            "schema": "ORDINARY_LEAN_CONTROLLER_RESULT_V3", "job": job, "context": context_ref,
            "inputs_after": roots, "resource_terminal": terminal_ref})
        self.conn.execute("CREATE TABLE builds(" + ",".join(k + (" INTEGER" if k == "exit_code" else " TEXT")
                          for k in self.row) + ")")
        self.conn.execute("INSERT INTO builds VALUES(" + ",".join("?" for _ in self.row) + ")", tuple(self.row.values()))
        parent_artifact = self.write("work/session/fixture/parent.olean", b"private parent")
        basis = {"toolchain": "fixture", "modules": {"Init": {"imports": [], "artifacts": [parent_artifact]}}}
        basis_ref = self.write("work/session/fixture/basis.json", basis)
        graph = {"schema": inputs.GRAPH_SCHEMA, "toolchain": "fixture", "basis": basis_ref,
            "modules": {"Init": {"imports": [], "is_module": False, "artifacts": [parent_artifact]}}}
        graph_ref = self.write("work/session/fixture/graph.json", graph)
        authority_payload = {"kind": "MAIN_CERTIFICATION_INPUT_BASIS_V1", "schema": inputs.AUTHORITY_SCHEMA,
            "build_kind": "LAKE_MODULE", "target": MODULE, "basis": basis_ref, "toolchain": "fixture",
            "actual_import_graph_ref": graph_ref,
            "actual_import_graph_sha256": hashlib.sha256(inputs.canonical(graph)).hexdigest(),
            "qualified_evidence_refs": [parent_artifact]}
        self.conn.execute("INSERT INTO events VALUES(1,'PROGRESS','main','',?,?,?)",
            (self.row["task_id"], self.row["run_id"], inputs.canonical(authority_payload).decode()))
        authority = dict(self.conn.execute("SELECT * FROM events WHERE event_id=1").fetchone())
        cert = {"schema": inputs.TASK_SCHEMA, "manifest": self.write("work/session/fixture/manifest.json", {}),
            "basis": basis_ref, "setup": module["setup_snapshot"],
            "basis_authority": {"event_id": 1, "event_sha256": inputs.authority_event_digest(authority)}}
        subject = {"asset_id": "fixture", "fqns": EXPORTS}
        self.conn.execute("INSERT INTO tasks VALUES(?,?)", (self.row["task_id"],
            inputs.canonical({"certification_inputs": cert, "certification_subject": subject}).decode()))
        payload = {"ordinary_module_artifact_observation": module, "strict_inputs_current": True,
            "resource_quiescence_qualified": True, "resource_observation": terminal["resource_observation"],
            **{k: terminal[k] for k in ("verified_metadata", "verified_stdout")}}
        for key, field in (("original_wait", "ordinary_lean_original_wait"), ("controller", "ordinary_lean_controller"),
                           ("main_ack", "owned_job_main_ack"), ("main_job_closure", "owned_job_main_closure")):
            payload[field] = terminal[key]
        self.conn.execute("INSERT INTO events VALUES(2,'BUILD_PASS','main',?,?,?,?)", (self.row["build_id"],
            self.row["task_id"], self.row["run_id"], inputs.canonical(payload).decode()))
        passed = dict(self.conn.execute("SELECT * FROM events WHERE event_id=2").fetchone())
        refs = [source, before, output, olean, module["publication"], module["setup_snapshot"],
                metadata_ref, stdout, graph_ref, parent_artifact, resource_ref, context_ref, terminal_ref,
                *(terminal[k] for k in ("original_wait", "controller", "main_ack", "main_job_closure"))]
        self.producer = {"schema": "MAIN_PUBLISHED_LEAF_METADATA_INPUT_V1", "build": self.row,
            "main_pass": passed, "observation": terminal, "subject": subject, "certification_inputs": cert,
            "basis_authority_event": authority, "evidence_refs": refs, "mathematical_acceptance": False}
        self.snapshot = self.write("work/session/fixture/producer.json", self.producer)
        self.expected = {"build_id": "B-new", "producer_snapshot": self.snapshot}
        self.publication_calls = []
        capsule_names = ["producer_value", "_producer_value", "validate_producer_ledger",
                         "_read_producer_snapshot_evidence", "read_producer_snapshot",
                         "producer_engineering_unpaid"]
        capsule_env = extract("metadata_observer_inputs.py", capsule_names, {
            "inputs": inputs, "need": need, "PRODUCER_SCHEMA": self.producer["schema"],
            **{k: getattr(capsule_owner, k) for k in (
                "HISTORICAL_PRODUCER_RECEIPT_SCHEMA", "PRODUCER_RECEIPT_SCHEMA",
                "PRODUCER_DATA_SCHEMA", "PRODUCER_DATA_FIELDS", "HISTORICAL_PRODUCER_SCHEMA")},
            "commands": commands, "publication": publication_contract, "Path": Path,
            "_publication": lambda root, value: self.publication_calls.append(value)})
        capsule = SimpleNamespace(**{k: capsule_env[k] for k in capsule_names},
            HISTORICAL_PRODUCER_SCHEMA=capsule_owner.HISTORICAL_PRODUCER_SCHEMA)
        publication = SimpleNamespace(BEFORE_SCHEMA="LEAN_EXPLICIT_SETUP_BEFORE_V1",
            before_schema=publication_contract.before_schema,
            read_record=lambda root, ref: inputs.strict_json(inputs.read_bound(root, ref)))
        # closing() must not close the shared :memory: fixture between negative cases.
        database = SimpleNamespace(execute=self.conn.execute, close=lambda: None)
        lineage = SimpleNamespace(ROOT_INPUTS=ROOTS, io=SimpleNamespace(_open_db=lambda root: database, digest=digest))
        self.env = extract("ordinary_module_evidence.py", ["_published_module_producer"], {
            "reference": contracts.current_leaf_reference,
            "need": need, "re": re, "Path": Path, "closing": closing, "PARTS": ("olean", "olean.server", "olean.private"),
            "evidence_io": lineage.io, "ROOT_INPUTS": ROOTS, "capsule": capsule, "inputs": inputs, "publication": publication})
        self.modules = {"metadata_observer_inputs": capsule, "leaf_compilation_evidence": publication}
        self.conn.commit()

    def consume(self):
        self.conn.commit()
        with patch.dict(sys.modules, self.modules):
            return self.env["_published_module_producer"](self.root, MODULE, self.expected)

    def test_real_files_and_main_ledger_feed_original_before_profile(self):
        result = self.consume()
        self.assertEqual(result["before"]["schema"], "LEAN_EXPLICIT_SETUP_BEFORE_V1")
        self.assertFalse(result["summary"]["mathematical_acceptance"])
        self.assertFalse(result["summary"]["fresh_kernel_replay"])
        self.assertIsNone(result["controller_inputs_current"])
        self.assertEqual(len(self.publication_calls), 1)

    def _recompile_fixture(self):
        """Rebind private unit rows, never manufacture production/native history."""
        module = self.producer["observation"]["module_artifact_observation"]
        cert = self.producer["certification_inputs"]
        policy = {"schema": commands.PUBLICATION_SCHEMA, "mode": commands.RECOMPILE_MODE,
                  "outputs": {part: value["binding"] for part, value in module["outputs"].items()}}
        cert.update(schema=inputs.RECOMPILE_TASK_SCHEMA, publication_policy=policy)
        module.update(recipe=commands.RECOMPILE_SCHEMA,
                      origin_observation=publication_contract.RECIPE_ORIGINS[commands.RECOMPILE_SCHEMA])
        before = inputs.strict_json(inputs.read_bound(self.root, module["before"]))
        output = inputs.strict_json(inputs.read_bound(self.root, module["binding"]))
        before["schema"] = publication_contract.RECOMPILE_BEFORE_SCHEMA
        before["profile"].update(schema=commands.RECOMPILE_SCHEMA, publication_policy=policy)
        output["profile"] = copy.deepcopy(before["profile"])
        for field, value in (("before", before), ("binding", output)):
            module[field] = self.write(module[field]["path"], value)
        changes = {module[key]["path"]: module[key] for key in ("before", "binding")}
        self.producer["evidence_refs"] = [changes.get(ref["path"], ref) for ref in self.producer["evidence_refs"]]
        payload = inputs.strict_json(self.producer["main_pass"]["payload"].encode())
        payload["ordinary_module_artifact_observation"] = module
        self.conn.execute("UPDATE events SET payload=? WHERE event_id=2", (inputs.canonical(payload).decode(),))
        self.producer["main_pass"] = dict(self.conn.execute("SELECT * FROM events WHERE event_id=2").fetchone())
        self.conn.execute("UPDATE tasks SET jsonl_raw=? WHERE task_id=?", (inputs.canonical({
            "certification_inputs": cert, "certification_subject": self.producer["subject"]}).decode(), self.row["task_id"]))
        self.expected["producer_snapshot"] = self.write(self.snapshot["path"], self.producer)

    def test_recompile_original_before_schema_is_consumed_without_relabelling(self):
        self._recompile_fixture()
        result = self.consume()
        self.assertEqual(result["producer_schema"], publication_contract.RECOMPILE_BEFORE_SCHEMA)
        self.assertEqual(result["before"]["profile"]["schema"], commands.RECOMPILE_SCHEMA)
        self.assertEqual(result["summary"]["origin_observation"],
                         publication_contract.RECIPE_ORIGINS[commands.RECOMPILE_SCHEMA])
        self.assertFalse(result["summary"]["mathematical_acceptance"])

    def test_recompile_policy_does_not_excuse_a_forged_main_actor(self):
        self._recompile_fixture()
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=2")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            self.consume()

    def test_forged_main_event_actor_is_rejected(self):
        self.conn.execute("UPDATE events SET agent='worker' WHERE event_id=2")
        with self.assertRaisesRegex(ValueError, "REAL_MAIN_PRODUCER_PASS"):
            self.consume()

    def test_later_unqualified_event_revokes_old_pass(self):
        self.conn.execute("INSERT INTO events VALUES(3,'PROGRESS','main','B-new','TASK-fixture','RUN-fixture',?)",
                          ('{"kind":"BUILD_RESULT_UNQUALIFIED"}',))
        with self.assertRaisesRegex(ValueError, "SUPERSEDED_PRODUCER_PASS"):
            self.consume()

    def test_changed_mathematical_source_is_rejected_by_actual_sha(self):
        self.write("FinitePGroups/Fixture.lean", b"def fixture : Nat := 2\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_changed_published_artifact_is_rejected_by_actual_sha(self):
        self.write(".lake/build/lib/lean/FinitePGroups/Fixture.olean", b"changed private artifact")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_snapshot_pin_cannot_follow_modified_capsule(self):
        self.expected["producer_snapshot"] = {**self.snapshot, "sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "PUBLISHED_PRODUCER_SNAPSHOT_CHANGED"):
            self.consume()

    def test_another_module_cannot_borrow_published_leaf(self):
        self.conn.commit()
        with patch.dict(sys.modules, self.modules), self.assertRaisesRegex(ValueError, "PUBLISHED_PRODUCER_MODULE"):
            self.env["_published_module_producer"](self.root, "FinitePGroups.Other", self.expected)

    def test_current_local_preserves_original_profile_and_checks_roots_and_actual_tools(self):
        producer = self.consume()
        tools = {name: {"path": str(self.root / (name + ".exe")), "sha256": name[0] * 64}
                 for name in ("lake", "lean")}
        producer["before"]["profile"]["toolchain"] = {"pinned": "fixture", "tools": copy.deepcopy(tools)}
        source = producer["before"]["profile"]["source"]
        history = {"inputs": {"files": producer["recorded_root_inputs"],
            "toolchain": {"pinned": "fixture", "tools": {**tools, "old_unused_command": {"path": "old", "sha256": "0" * 64}}}}}
        desc = {"producer_modules": {MODULE: self.expected}}
        lineage = SimpleNamespace(ROOT_INPUTS=ROOTS,
            check_ref=lambda root, ref: (inputs.read_bound(root, ref), ref)[1],
            stream_ref=lambda root, path: inputs.root_reference(root, path))
        env = extract("asset_math_io.py", ["current_local"], {"Path": Path, "need": need,
            "descriptor": lambda contract: desc, "source_inventory": lambda root, contract: {"modules": {MODULE: source}},
            "historical_parents": lambda *args: ({}, []), "module_producer": lambda *args: producer,
            "lineage": lineage})
        result = env["current_local"](self.root, {}, history)
        self.assertEqual(result["artifacts"][MODULE], producer["artifacts"])
        self.assertEqual(result["engineering"][MODULE]["engineering_unpaid"], [])
        producer["before"]["profile"]["toolchain"]["tools"]["lean"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "NEW_PRODUCER_TOOLCHAIN_MISMATCH:lean"):
            env["current_local"](self.root, {}, history)


class CompanionAdapterTests(PrivateFiles):
    def setUp(self):
        super().setUp()
        self.schema = "CURRENT_BOUND_METADATA_COMPANION_INSPECTION_V1"
        self.implementations = {k: self.write("tools/coordinator/" + file, ("fixture " + file).encode())
            for k, file in (("template", "bounded_inspector.lean"), ("renderer", "bounded_metadata.py"),
                            ("parser", "theorem_tree.py"))}
        self.source = self.write("work/session/fixture/bounded_inspector.lean", b"exact composite source\n")
        capsule = self.write("work/session/fixture/producer.json", {"fixture": "producer"})
        package_ref = self.write("work/session/fixture/preparation.json", {"fixture": "preparation"})
        frozen = self.write("work/session/fixture/frozen.md", b"Actual frozen unit statement\n")
        self.contract = {"asset_id": "fixture", "declarations": EXPORTS, "critical_declarations": [],
            "source_files": [frozen["path"]],
            "artifact_generation": {"producer_modules": {MODULE: {"build_id": "B-producer", "producer_snapshot": capsule}}}}
        self.spec = {"schema": self.schema, "build_id": "B-observer", "exports": EXPORTS,
            "scope": [MODULE], "limits": {"fixture": 1}, "preparation": package_ref, **self.implementations}
        q = {"schema": "LEAN_BOUNDED_METADATA_QUERY_V2", "fqns": EXPORTS, "target_module": MODULE,
            "semantic_inspection": {"exports": EXPORTS, "scope_modules": [MODULE], "limits": self.spec["limits"]}}
        self.observation = {"modules": {MODULE: {"olean_path": str(self.root / '.lake/build/lib/lean/FinitePGroups/Fixture.olean')}},
            "declarations": {EXPORTS[0]: {"definition_expr": {"actual": "unit seam"}}}, "raw_sha256": "a" * 64}
        self.context = {"package_ref": package_ref, "package": {"subject": {"asset_id": "fixture", "frozen_statement": frozen},
            "source": self.source, "producer_build_id": "B-producer", "binding": {"producer": capsule}},
            "observed": {"verified_stdout": self.write(".coord/build_exit/B-observer.stdout", b"unit stream")},
            "query": q, "native_metadata": {"subject": {"inputs_before": list(self.implementations.values())}},
            "basis": {"modules": {MODULE: {}}}, "metadata": {"semantic_inspection": self.observation,
                "metadata_segment_sha256": "b" * 64, "semantic_segment_bytes": 11},
            "passed": {"event_id": 8}}
        self.calls = []
        def qualifier(root, conn, **kwargs):
            self.calls.append((root, kwargs))
            return self.context
        database = SimpleNamespace(execute=lambda *args: None, close=lambda: None)
        self.io = SimpleNamespace(exact_keys=exact, read_ref=inputs.read_bound,
                                  _open_db=lambda root: database, digest=digest)
        self.metadata = SimpleNamespace(COMPANION_QUERY_SCHEMA=q["schema"],
                                       render_source=lambda **kwargs: "exact composite source\n")
        self.env = extract("lineage_evidence.py", ["_registered_inspection", "_companion_inspection", "actual_inspection"], {
            "Path": Path, "closing": closing, "need": need, "io": self.io,
            "recorded_observe_context": qualifier, "metadata": self.metadata, "protected_json": protected_json,
            "_static_archived_review_authority": review_authority,
            "COMPANION_INSPECTION_SCHEMA": self.schema,
            "COMPACT_SEMANTIC_INSPECTION_SCHEMA": lineage_owner.COMPACT_SEMANTIC_INSPECTION_SCHEMA,
            "CROSS_MODULE_COMPANION_INSPECTION_SCHEMA": lineage_owner.CROSS_MODULE_COMPANION_INSPECTION_SCHEMA})

    def consume(self, **kwargs):
        with patch.dict(sys.modules, {"bounded_metadata": self.metadata}):
            return self.env["actual_inspection"](self.root, self.contract, self.spec, {"scope": [MODULE]}, **kwargs)

    def test_actual_old_records_are_forwarded_without_synthetic_definition(self):
        result = self.consume()
        self.assertIs(result["observation"], self.observation)
        self.assertTrue(result["inspection_only_not_fresh_replay"])
        self.assertEqual(self.calls[0][1], {"package_path": self.spec["preparation"]["path"], "build_id": "B-observer"})

    def test_native_gate_refusal_propagates_without_alternate_acceptance(self):
        def refuse(*args, **kwargs):
            raise ValueError("REAL_NATIVE_MAIN_PASS_REQUIRED")
        self.env["recorded_observe_context"] = refuse
        with self.assertRaisesRegex(ValueError, "REAL_NATIVE_MAIN_PASS_REQUIRED"):
            self.consume()

    def test_another_primary_subject_is_rejected(self):
        self.context["query"]["fqns"] = [EXPORTS[0]]
        with self.assertRaisesRegex(ValueError, "COMPANION_EXACT_ASSET_QUERY"):
            self.consume()
        self.context["query"]["fqns"] = EXPORTS
        self.contract["source_files"] = ["work/session/another/frozen.md"]
        with self.assertRaisesRegex(ValueError, "COMPANION_FROZEN_STATEMENT_SCOPE"):
            self.consume()

    def test_original_template_and_unique_native_vector_are_required(self):
        subject = self.context["native_metadata"]["subject"]
        original = copy.deepcopy(subject["inputs_before"])
        template = self.implementations["template"]
        cases = {
            "missing_template": [ref for ref in original if ref["path"] != template["path"]],
            "changed_template": [{**ref, "sha256": "0" * 64} if ref["path"] == template["path"]
                                 else ref for ref in original],
            "duplicate_path": [*original, original[0]],
        }
        for label, retained in cases.items():
            with self.subTest(label=label):
                subject["inputs_before"] = retained
                with self.assertRaisesRegex(ValueError, "COMPANION_ORIGINAL_IMPLEMENTATION_BINDING"):
                    self.consume()
        subject["inputs_before"] = original

    def test_generation_owners_without_facades_preserve_current_pins(self):
        # The authenticated native-context seam supplies the original owner
        # vector; its full profile/order validation remains in read_main_interval.
        owners = [self.write("tools/coordinator/" + filename, b"original generation owner\n")
                  for filename in ("metadata_source.py", "bounded_inspection_source.py",
                                   "bounded_inspection_contract.py")]
        retained = [self.implementations["template"], *owners]
        subject = self.context["native_metadata"]["subject"]
        subject["input_profile"] = "OWNED_LEAN_PRODUCER_INPUTS_V9"
        subject["inputs_before"] = copy.deepcopy(retained)
        result = self.consume()
        self.assertIs(result["observation"], self.observation)
        self.assertEqual(subject["inputs_before"], retained)
        self.assertEqual(len(self.calls), 1)
        for key in ("template", "renderer", "parser"):
            with self.subTest(current_pin=key):
                path = self.root / self.implementations[key]["path"]
                original = path.read_bytes()
                try:
                    path.write_bytes(b"unbound current consumer mutation\n")
                    with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                        self.consume()
                finally:
                    path.write_bytes(original)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(subject["inputs_before"], retained)

    def test_current_python_reader_change_keeps_original_lean_interval(self):
        original = copy.deepcopy(self.context["native_metadata"]["subject"]["inputs_before"])
        for key in ("parser", "renderer"):
            self.spec[key] = self.write(self.implementations[key]["path"], b"current pure consumer revision\n")
        result = self.consume()
        self.assertIs(result["observation"], self.observation)
        self.assertEqual(self.context["native_metadata"]["subject"]["inputs_before"], original)

    def test_source_mutation_is_rejected(self):
        self.write(self.source["path"], b"changed composite source\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_different_leaf_producer_cannot_share_observation(self):
        self.contract["artifact_generation"]["producer_modules"][MODULE]["build_id"] = "B-other"
        with self.assertRaisesRegex(ValueError, "COMPANION_EXACT_LEAF_PRODUCER"):
            self.consume()

    def test_new_protocol_does_not_reinterpret_signed_old_environment(self):
        with self.assertRaisesRegex(ValueError, "SIGNED_INSPECTION_REQUIRED"):
            self.consume(registered_environment={"old": "signed"})


class AncestorOwnedAdapterTests(PrivateFiles):
    def setUp(self):
        super().setUp()
        self.target = self.write("work/session/fixture/bounded_inspector.lean", b"unexecuted replay fixture\n")
        self.stdout = self.write(".coord/build_exit/B-replay.stdout", b"unexecuted replay output fixture\n")
        self.row = {"build_id": "B-replay", "validated_target": self.target["path"],
            "source_fingerprint": self.target["sha256"], "task_id": "TASK", "run_id": "RUN", "tokens": 0}
        roots = [self.write(n, n.encode()) for n in ROOTS]
        self.controller = self.write("tools/coordinator/builds.py", b"original controller\n")
        self.metadata = {"schema": "BUILD_RUNNER_ORDINARY_LEAN_LOG_V3", "stdout": self.stdout,
            "subject": {"inputs_before": [*roots, self.target, self.controller]}}
        self.terminal = {"inputs_current": False, "resource_quiescence_qualified": True,
            "verified_stdout": self.stdout, "historical_native_interval_verified": True,
            "evidence_scope": "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL", "mathematical_acceptance": False,
            "terminal": True, "child_returncode": 0,
            **{k: self.write(".coord/build_exit/B-replay." + k + ".json", {"fixture": k})
               for k in ("verified_metadata", "original_wait", "main_ack", "main_job_closure", "controller_ref")},
            "resource_observation": {"fixture": True}}
        self.event = {"event_id": 1, "agent": "main", "task_id": "TASK", "run_id": "RUN", "payload": "{}"}
        self.native = SimpleNamespace(read_main_interval=lambda root, db, bid, cls, kind:
            (self.row, self.terminal, self.event, self.metadata))
        self.env = extract("ancestor_kernel.py", ["_recorded_owned_native_build"], {
            "need": need, "read_ref": inputs.read_bound, "strict_json": json.loads, "digest": digest,
            "ROOT_INPUTS": ROOTS, "inputs": inputs, "native_evidence": self.native,
            "file_ref": lambda root, path: inputs.root_reference(root, path)})

    def consume(self):
        with patch.dict(sys.modules, {"owned_native_evidence": self.native}):
            return self.env["_recorded_owned_native_build"](self.root, None, self.row, self.target)

    def test_owned_native_adapter_grants_no_replay_or_math_flag(self):
        result = self.consume()
        self.assertEqual(result["stdout"], self.stdout)
        self.assertNotIn("fresh_kernel_replay", result)
        self.assertNotIn("mathematical_acceptance", result)

    def test_wrong_main_identity_is_rejected(self):
        self.event["agent"] = "worker"
        with self.assertRaisesRegex(ValueError, "MAIN_BUILD_PASS_OWNER"):
            self.consume()

    def test_changed_replay_source_is_rejected(self):
        self.write(self.target["path"], b"changed replay fixture\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_a_current_build_flag_cannot_replace_original_interval(self):
        self.terminal["inputs_current"] = True
        with self.assertRaisesRegex(ValueError, "ORIGINAL_OWNED_NATIVE_REQUIRED"):
            self.consume()

    def test_control_change_is_reported_and_math_root_change_still_rejects(self):
        self.write(self.controller["path"], b"new pure controller revision\n")
        result = self.consume()
        self.assertEqual(result["controller_drift"], [self.controller["path"]])
        self.assertFalse(result["terminal"]["inputs_current"])
        self.write("lean-toolchain", b"new toolchain\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_changed_stdout_is_rejected(self):
        self.write(self.stdout["path"], b"changed replay output\n")
        with self.assertRaisesRegex(ValueError, "NATIVE_STDOUT_BINDING"):
            self.consume()


class ObserveHistoricalContextTests(PrivateFiles):
    """Actual common data joins; original native OS authority is an explicit seam."""
    def setUp(self):
        super().setUp()
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE tasks(task_id,jsonl_raw)")
        self.directory = "work/session/fixture/"
        source = self.write(self.directory + "bounded_inspector.lean", b"fixed private observer\n")
        self.q = {"limits": {"max_batch_bytes": 1000}}
        binding = {"schema": "UNIT_METADATA_BINDING",
            "query": self.write(self.directory + "query.json", self.q),
            "basis": self.write(self.directory + "basis.json", {"modules": {MODULE: {"imports": []}}})}
        subject = {"asset_id": "fixture", "source_grade": "TECHNICAL_HELPER"}
        self.producer = {"build": {"build_id": "B-producer"}, "subject": subject}
        binding["producer"] = self.write(self.directory + "producer.json", self.producer)
        self.package = {"schema": "LEAN_METADATA_OBSERVER_PREPARATION_V1", "task_id": "TASK-fixture",
            "binding": binding, "source": source, "subject": subject, "producer_build_id": "B-producer",
            "admission": {}, "mathematical_acceptance": False}
        self.package_ref = self.write(self.directory + "preparation.json", self.package)
        self.parsed_task = {"kind": "OBSERVE", "input_binding": binding, "subject": subject,
            "source": {k: source[k] for k in ("path", "sha256")}, "directory": self.directory}
        self.conn.execute("INSERT INTO tasks VALUES(?,?)", ("TASK-fixture", inputs.canonical(self.parsed_task).decode()))
        self.row = {"task_id": "TASK-fixture", "validated_target": source["path"], "source_fingerprint": source["sha256"]}
        self.data = {"schema": "UNIT_METADATA_OBSERVATION", "current": True, "binding": binding,
            "native_input_interval_qualified": False, "parent_l2_qualified": False,
            "compilation_closure_qualified": False, "mathematical_acceptance": False,
            "reader_tcb_observation": {"current": True, "native_input_interval_qualified": False,
                                       "mathematical_acceptance": False}}
        qualified = copy.deepcopy(self.data)
        qualified["native_input_interval_qualified"] = True
        qualified["reader_tcb_observation"]["native_input_interval_qualified"] = True
        self.event = {"payload": inputs.canonical({"metadata_data_observation": qualified}).decode()}
        self.evidence = {"terminal": True, "child_returncode": 0, "inputs_current": False,
            "historical_native_interval_verified": True, "evidence_scope": "HISTORICAL_MAIN_ACCEPTED_NATIVE_INTERVAL",
            "mathematical_acceptance": False, "resource_quiescence_qualified": True,
            "resource_observation": {"fixture": "native seam"},
            "verified_stdout": self.write(".coord/build_exit/B-fixture.stdout", b"actual private output bytes\n"),
            **{k: self.write(".coord/build_exit/B-fixture." + k + ".json", {"fixture": k})
               for k in ("verified_metadata", "original_wait", "main_ack", "main_job_closure", "controller_ref")}}
        self.raw_metadata = {"fixture": "original native schema unit seam"}
        self.metadata_result = {"actual": "parsed private output seam"}
        self.calls = []
        def current_inputs(root, row, evidence):
            self.calls.append((root, row, evidence))
            return self.data
        self.capsule = SimpleNamespace(binding=lambda value: value, OBSERVATION_SCHEMA=self.data["schema"],
            verify_recorded_metadata_inputs=current_inputs,
            producer_value=lambda root, ref: inputs.strict_json(inputs.read_bound(root, ref)),
            validate_producer_ledger=lambda conn, root, producer: None,
            producer_engineering_unpaid=lambda root, producer: [])
        self.native = SimpleNamespace(read_main_interval=lambda root, conn, bid, cls, kind:
            (self.row, self.evidence, self.event, self.raw_metadata))
        self.metadata = SimpleNamespace(checked_query=lambda value: value,
            parse_output=lambda *args, **kwargs: self.metadata_result,
            bind_data_fingerprints=lambda *args, **kwargs: {"fixture": "joined"})
        self.modules = {"metadata_observer_inputs": self.capsule, "owned_native_evidence": self.native,
            "bounded_metadata": self.metadata, "certification_task_contract": SimpleNamespace(parse_task=lambda card: card)}
        self.env = extract("lineage_evidence.py", ["_observe_context_from_native", "qualified_observe_context"],
                           {"need": need, "metadata": self.metadata, "inputs": inputs,
                            "contracts": self.modules["certification_task_contract"],
                            "capsule": self.capsule, "native_evidence": self.native})

    def consume(self):
        with patch.dict(sys.modules, self.modules):
            return self.env["qualified_observe_context"](self.root, self.conn,
                package_path=self.package_ref["path"], build_id="B-fixture")

    def test_actual_historical_context_keeps_native_and_math_scopes_separate(self):
        result = self.consume()
        self.assertEqual(len(self.calls), 1)
        self.assertIs(result["metadata"], self.metadata_result)
        self.assertFalse(result["observed"]["inputs_current"])
        self.assertTrue(result["observed"]["mathematical_sources_current"])
        self.assertFalse(result["observed"]["mathematical_acceptance"])
        self.assertFalse(self.data["native_input_interval_qualified"])
        self.assertEqual(result["observed"]["controller"], self.evidence["controller_ref"])

    def test_unqualified_native_or_changed_current_math_cannot_reach_parser(self):
        self.evidence["historical_native_interval_verified"] = False
        with self.assertRaisesRegex(ValueError, "ORIGINAL_MAIN_NATIVE_INTERVAL_REQUIRED"):
            self.consume()
        self.assertEqual(self.calls, [])
        self.evidence["historical_native_interval_verified"] = True
        def refuse(*args):
            raise ValueError("INPUT_CONTENT_CHANGED")
        self.capsule.verify_recorded_metadata_inputs = refuse
        with self.assertRaisesRegex(ValueError, "INPUT_CONTENT_CHANGED"):
            self.consume()

    def test_main_data_join_and_real_task_binding_cannot_be_borrowed(self):
        old = self.event["payload"]
        self.event["payload"] = "{}"
        with self.assertRaisesRegex(ValueError, "MAIN_METADATA_DATA_JOIN"):
            self.consume()
        self.event["payload"] = old
        self.parsed_task["source"]["sha256"] = "f" * 64
        self.conn.execute("UPDATE tasks SET jsonl_raw=?", (inputs.canonical(self.parsed_task).decode(),))
        with self.assertRaisesRegex(ValueError, "SIGNED_OBSERVER_PACKAGE"):
            self.consume()

    def test_original_stdout_change_fails_actual_reference_read(self):
        self.write(self.evidence["verified_stdout"]["path"], b"changed output\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_new_consumers_have_no_import_back_to_observe_or_service(self):
        for filename, functions in (("ordinary_module_evidence.py", {"_published_module_producer"}),
            ("lineage_evidence.py", {"_companion_inspection", "qualified_observe_context", "_observe_context_from_native"}),
            ("ancestor_kernel.py", {"_recorded_owned_native_build"})):
            tree = ast.parse((HERE / filename).read_text(encoding="utf-8"))
            for function in (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in functions):
                imports = set()
                for node in ast.walk(function):
                    if isinstance(node, ast.Import):
                        imports.update(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom):
                        imports.add(node.module)
                self.assertFalse(imports & {"certification_observe", "certification_service", "builds", "build_runner"},
                                 (filename, function.name, imports))


class HistoricalMetadataInputTests(PrivateFiles):
    """The original native-chain validator is separate, never paid by this class."""
    def setUp(self):
        super().setUp()
        self.target = "work/session/fixture/bounded_inspector.lean"
        self.source = self.write(self.target, b"fixed Lean observer source\n")
        roots = [self.write(n, (n + "\n").encode()) for n in ROOTS]
        consumer = self.write("tools/coordinator/builds.py", b"original controller\n")
        self.binding_value = {"schema": "LEAN_BOUNDED_METADATA_TASK_INPUTS_V1", **{
            key: self.write("work/session/fixture/" + key + ".json", {"fixture": key})
            for key in ("basis", "query", "reader_toolchain", "reader_setup", "producer")}}
        self.artifact = self.write(".lake/build/lib/lean/FinitePGroups/Fixture.olean", b"private artifact")
        refs = [self.source, *roots, *(v for k, v in self.binding_value.items() if k != "schema"), self.artifact]
        self.recipe = {"schema": "UNIT_SEAM_NOT_EXECUTED", "build_id": "B-history"}
        marker = self.write(".coord/metadata_bootstrap/B-history/.owner.json",
            {"schema": "OWNED_METADATA_WORKSPACE_V1", "recipe": self.recipe})
        self.summary = {"binding": self.binding_value, "source": self.source, "current": True,
            "native_input_interval_qualified": False, "parent_l2_qualified": False,
            "compilation_closure_qualified": False, "mathematical_acceptance": False}
        retained = [*roots, consumer, self.source]
        subject = {"inputs_before": retained, "metadata_recipe": self.recipe, "metadata_workspace": marker}
        self.evidence = {"header_data": self.binding_value,
            "metadata": {"subject": subject, "metadata_data_observation": copy.deepcopy(self.summary)},
            "controller": {"metadata_data_observation": copy.deepcopy(self.summary)},
            "checked": [self.write(".coord/build_exit/B-history.metadata.json", {"original": "immutable native fixture"})]}
        self.row = {"class": "B1", "build_kind": "LEAN_FILE", "state": "DONE", "exit_code": 0,
                    "validated_target": self.target, "source_fingerprint": self.source["sha256"]}
        self.plan_calls = []
        def selection(root, **kwargs):
            self.plan_calls.append(kwargs)
            return {"private": "per-call", "paths": [self.root / r["path"] for r in refs],
                    "files": refs}
        self.env = extract("metadata_observer_inputs.py", ["verify_recorded_metadata_inputs"], {
            "binding": data_contracts.metadata_binding,
            "inputs": inputs, "need": need, "TASK_SCHEMA": self.binding_value["schema"],
            "REFERENCE_FIELDS": ("basis", "query", "reader_toolchain", "reader_setup", "producer"),
            "_plan": selection, "_observation_summary": lambda *args, **kwargs: self.summary,
            "field": lambda record, value, key: record["metadata_" + key],
            "record_keys": lambda value: {"observation": "metadata_data_observation"},
            "workspace_marker": lambda value, recipe: {"schema": "OWNED_METADATA_WORKSPACE_V1", "recipe": recipe}})

    def consume(self):
        return self.env["verify_recorded_metadata_inputs"](self.root, self.row, self.evidence)

    def test_controller_revision_preserves_fixed_math_inputs_without_native_or_math_pass(self):
        self.write("tools/coordinator/builds.py", b"revised pure controller liveness\n")
        result = self.consume()
        self.assertFalse(result["native_input_interval_qualified"])
        self.assertFalse(result["mathematical_acceptance"])
        self.assertEqual(len(self.plan_calls), 1)

    def test_lean_source_change_is_rejected(self):
        self.write(self.target, b"changed Lean observer source\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_toolchain_or_lock_change_is_rejected(self):
        for path in ROOTS:
            original = (self.root / path).read_bytes()
            self.write(path, b"changed\n")
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
                self.consume()
            self.write(path, original)

    def test_query_or_selected_artifact_change_is_rejected(self):
        for ref in (self.binding_value["query"], self.artifact):
            original = (self.root / ref["path"]).read_bytes()
            self.write(ref["path"], b"changed bound input\n")
            with self.subTest(path=ref["path"]), self.assertRaisesRegex(ValueError, "INPUT_CONTENT_CHANGED"):
                self.consume()
            self.write(ref["path"], original)

    def test_original_controller_and_runner_data_must_match(self):
        self.evidence["controller"]["metadata_data_observation"]["mathematical_acceptance"] = True
        with self.assertRaisesRegex(ValueError, "HISTORICAL_METADATA_ORIGINAL_INPUT_INTERVAL"):
            self.consume()

    def test_full_original_evidence_is_rechecked_after_input_hashing(self):
        self.write(self.evidence["checked"][0]["path"], b"changed original evidence\n")
        with self.assertRaisesRegex(ValueError, "BOUND_INPUT_CHANGED"):
            self.consume()

    def test_no_b2_or_incomplete_run_can_use_metadata_history(self):
        for changed in ({"class": "B2"}, {"state": "RUNNING"}, {"exit_code": 1}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "HISTORICAL_METADATA_B1_ONLY"):
                self.env["verify_recorded_metadata_inputs"](self.root, {**self.row, **changed}, self.evidence)



class CurrentOriginBoundaryTests(PrivateFiles):
    """A fresh in-memory build row; all original OS/native proof is a unit seam."""

    def setUp(self):
        super().setUp()
        self.expected = {"build_id": "B-origin-fixture"}
        self.trace = []
        self.origin = {"before": {"inputs": {"fixture": "historical-inputs"}},
                       "summary": {"mathematical_acceptance": False}}
        self.stack = self.enterContext(ExitStack())
        self.stack.enter_context(patch.object(native_leaf.strict_io, "_open_db", side_effect=self.database))
        self.stack.enter_context(patch.object(native_leaf.intent, "_direct_leaf_target", return_value=True))
        self.require_build = self.stack.enter_context(patch.object(
            native_leaf.prior_native, "require_build", side_effect=self.build_gate))
        self.require_inputs = self.stack.enter_context(patch.object(
            native_leaf.prior_native, "require_recorded_inputs", side_effect=self.input_gate))
        self.stack.enter_context(patch.object(native_leaf, "_published_group_resource", side_effect=self.group))
        self.stack.enter_context(patch.object(native_leaf, "_publication_evidence", side_effect=self.publication))
        self.native = self.stack.enter_context(patch.object(
            native_leaf, "recorded_native_publication", side_effect=self.recorded))
        self.full = self.stack.enter_context(patch.object(
            native_leaf, "consumer", side_effect=ValueError("CURRENT_IMPORT_BYTES")))

    def database(self, root):
        self.assertEqual(root, self.root)
        conn = sqlite3.connect(":memory:", isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE builds(build_id TEXT,class TEXT,build_kind TEXT,validated_target TEXT)")
        conn.execute("INSERT INTO builds VALUES(?,?,?,?)",
                     (self.expected["build_id"], "B2", "LAKE_MODULE", MODULE))
        conn.execute("CREATE TABLE events(event_id INTEGER PRIMARY KEY,event_type,agent,build_id,task_id,run_id,payload)")
        return conn

    def build_gate(self, build):
        self.assertEqual(build, self.expected["build_id"])
        self.trace.append("build")

    def input_gate(self, value):
        self.assertEqual(value, self.origin["before"]["inputs"])
        self.trace.append("prior-inputs")

    @contextmanager
    def group(self, root, row):
        self.trace.append("group-enter")
        try:
            yield
        finally:
            self.trace.append("group-exit")

    @contextmanager
    def publication(self, root, row, expected):
        self.assertEqual(expected, self.expected)
        self.trace.append("publication-enter")
        try:
            yield
        finally:
            self.trace.append("publication-exit")

    def recorded(self, root, conn, row, module, expected):
        self.assertEqual((root, row["build_id"], module, expected),
                         (self.root, self.expected["build_id"], MODULE, self.expected))
        self.trace.append("native")
        return self.origin

    def test_origin_requires_same_live_boundaries_native_and_prior_input_checks(self):
        value = native_leaf.module_production_origin(self.root, MODULE, self.expected)
        self.assertIs(value, self.origin)
        self.full.assert_not_called()
        self.assertEqual(self.trace, ["build", "group-enter", "publication-enter", "native",
                                     "publication-exit", "group-exit", "prior-inputs"])
        self.assertFalse(value["summary"]["mathematical_acceptance"])
        self.native.side_effect = ValueError("original native interval rejected")
        self.trace.clear()
        with self.assertRaisesRegex(ValueError, "original native interval rejected"):
            native_leaf.module_production_origin(self.root, MODULE, self.expected)
        self.assertEqual(self.trace, ["build", "group-enter", "publication-enter",
                                     "publication-exit", "group-exit"])

    def test_public_producer_keeps_full_map_failure_and_origin_cannot_skip_prior_inputs(self):
        with self.assertRaisesRegex(ValueError, "CURRENT_IMPORT_BYTES"):
            native_leaf.module_producer(self.root, MODULE, self.expected)
        self.full.assert_called_once()
        self.native.assert_not_called()
        self.require_inputs.side_effect = ValueError("original prior inputs rejected")
        with self.assertRaisesRegex(ValueError, "original prior inputs rejected"):
            native_leaf.module_production_origin(self.root, MODULE, self.expected)
        self.native.assert_called_once()
        self.assertEqual(self.trace[-2:], ["publication-exit", "group-exit"])


if __name__ == "__main__":
    unittest.main()
