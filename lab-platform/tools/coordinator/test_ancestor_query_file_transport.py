"""Twelve synthetic transport tests; no DB, native process or production package.

Load the real query module and the actual edited planner/phase/preparer functions.
Only unrelated filesystem, producer provenance and native authority dependencies
are replaced by an in-memory fixture. This does not qualify a native interval.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
from importlib.machinery import SourceFileLoader
import json
import os
from pathlib import Path, PureWindowsPath
import re
import sys
from types import SimpleNamespace as NS
import unittest

HERE = Path(__file__).resolve().parent
_DEFAULT_IMPLEMENTATION = HERE if (HERE / "ancestor_query_contract.py").is_file() else HERE / "candidate"
_DEFAULT_BASELINE = HERE / "testdata" / "ancestor_query_contract_before_file.txt"
if not _DEFAULT_BASELINE.is_file():
    _DEFAULT_BASELINE = HERE / "original" / "ancestor_query_contract.py"
IMPLEMENTATION_DIR = Path(os.environ.get(
    "FPG_ANCESTOR_IMPLEMENTATION_DIR", str(_DEFAULT_IMPLEMENTATION))).resolve()
BASELINE_FILE = Path(os.environ.get(
    "FPG_ANCESTOR_BASELINE_FILE", str(_DEFAULT_BASELINE))).resolve()
MODULE_NAMES = ("ancestor_query_contract.py", "metadata_observer_inputs.py", "certification_observe.py")
BASELINE_SHA256 = "d278597bbc3c8677d5efa3f6d9f9f900fb94b744b6ee86c8b47d3b0e990e2521"
# Compile precisely these once-read bytes; the printed hashes identify the code
# actually exercised, including the two modules whose exact functions are loaded.
LOADED_SOURCES = {path: path.read_bytes() for path in
                  [*((IMPLEMENTATION_DIR / name).resolve() for name in MODULE_NAMES), BASELINE_FILE]}
if hashlib.sha256(LOADED_SOURCES[BASELINE_FILE]).hexdigest() != BASELINE_SHA256:
    raise RuntimeError("ANCESTOR_TRANSPORT_TEST_BASELINE_SHA256_MISMATCH")


def loaded_source_report():
    def binding(path):
        raw = LOADED_SOURCES[path]
        return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    return {"python": sys.version, "implementation_directory": str(IMPLEMENTATION_DIR),
            "implementation_modules": [binding((IMPLEMENTATION_DIR / name).resolve()) for name in MODULE_NAMES],
            "baseline": binding(BASELINE_FILE),
            "loading": "Full query module; exact edited AST functions of planner/phase/preparer; external dependencies synthetic"}


def load_query(path, name):
    path = path.resolve()
    spec = importlib.util.spec_from_loader(name, SourceFileLoader(name, str(path)))
    module = importlib.util.module_from_spec(spec)
    exec(compile(LOADED_SOURCES[path], str(path), "exec"), module.__dict__)
    return module


Q = load_query(IMPLEMENTATION_DIR / "ancestor_query_contract.py", "implementation_query_file_contract")
OLD = load_query(BASELINE_FILE, "baseline_query_file_contract")
TEMPLATE = 'import Lean\nnamespace FPG.BoundedAncestor\ndef wirePrefix := "' + Q.COMPACT_PREFIX + '"\nend FPG.BoundedAncestor\n__RUN_COMMAND__\n'
DELTA_TEMPLATE = 'import Lean\ndef wirePrefix := "' + Q.PARENT_DELTA_PREFIX + '"\n__RUN_COMMAND__\n'


def real_functions(path, names, environment):
    path = path.resolve()
    tree = ast.parse(LOADED_SOURCES[path].decode("utf-8"), filename=str(path))
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in selected} == set(names)
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), "exec"), environment)
    return environment


class MemoryWindowsPath(PureWindowsPath):
    """The preparer only asks whether a synthetic before snapshot exists."""
    def exists(self):
        return False


class Fixture:
    def __init__(self):
        self.root = MemoryWindowsPath("C:/work/群论样例")
        self.files = {}
        self.plan_calls = 0
        self.capture_calls = 0
        self.limits = {key: 1000 for key in Q.LIMIT_KEYS}
        self.basis = {"toolchain": "synthetic-pinned-toolchain"}
        self.setup = {"importArts": {"Test.Leaf": [["C:/work/群论样例/Test.olean"], []]}}
        self.reader = {"modules": {}}
        self.statement = self.put("work/session/SYN/main/statement.txt", b"synthetic statement")
        self.producer = {
            "build": {"validated_target": "Test.Leaf", "build_id": "B-SYNTHETIC-PRODUCER"},
            "subject": {"fqns": ["Test.Leaf.main"], "frozen_statement": self.statement},
            "evidence_refs": [], "observation": {},
        }
        self.inputs = NS(
            canonical=lambda value: Q.canonical(value) + b"\n",
            strict_json=Q.strict_json, reference=self.reference, relative=self.relative,
            read_bound=self.read_bound, read_file=self.read_file,
            plain=lambda root: root, toolchain_root=lambda root: (self.basis["toolchain"], self.root),
            planning_paths=NS(_current=lambda: self), MAX_SOURCE_BYTES=8 << 20,
            root_reference=self.root_reference, source_path=lambda root, kind, target: root / target,
            _ordered=self.ordered, resolve_file=lambda root, pinned, ref: root / ref["path"],
        )
        self.headers = NS(
            _target=lambda *args: None, verify_reader_environment=lambda *args: None,
            _reader_context=lambda *args: self,
            _reader_context_values=lambda *args: (self.reader, MemoryWindowsPath("C:/Lean")),
            _basis=lambda root, value: Q.strict_json(self.read_bound(root, value["basis"])),
            _module_data=lambda *args, **kwargs: ([], {}), _digest=Q.digest,
            _fixed_data_refs=lambda root, pinned, value, basis, source:
                [{"location": "repository", **ref} for ref in (value["basis"], value["query"], source)],
        )
        env = dict(
            Path=MemoryWindowsPath, ancestor_query=Q, need=Q.need, inputs=self.inputs,
            headers=self.headers, os=NS(environ={}),
            ANCESTOR_TASK_SCHEMA="LEAN_ANCESTOR_DATA_TASK_INPUTS_V1",
            ANCESTOR_ROOT_TASK_SCHEMA="LEAN_ANCESTOR_DATA_TASK_INPUTS_V2",
            ANCESTOR_TASK_SCHEMAS={"LEAN_ANCESTOR_DATA_TASK_INPUTS_V1", "LEAN_ANCESTOR_DATA_TASK_INPUTS_V2"},
            ANCESTOR_PHASE_SCHEMA="LEAN_ANCESTOR_PHASE_CONTEXT_V1",
            ANCESTOR_SELECTION_SCHEMA="LEAN_ANCESTOR_DATA_SELECTION_V1",
            ANCESTOR_SCOPE="ANCESTOR_NATIVE_DATA_ONLY_REPLAY_AND_SEMANTICS_UNPAID",
            SELECTION_SCHEMA="synthetic-unused", SCOPE="synthetic-unused",
            ancestor_binding=lambda value: value, _typed_binding=lambda value: value,
            _reference_fields=lambda value: ("basis", "query", "reader_toolchain", "reader_setup", "producer", "phase_context"),
            _producer_value=lambda root, reference: (self.producer, []),
            _derive_basis=lambda *args, **kwargs: self.basis,
            _reader_setup_from_context=lambda *args, **kwargs: self.setup,
            _reader_refs_from_context=lambda *args, **kwargs: ([], self.root),
        )
        self.env = real_functions(IMPLEMENTATION_DIR / "metadata_observer_inputs.py", [
            "_ancestor_query_data", "ancestor_query_from_context", "_main_ref",
            "_ancestor_transport", "ancestor_phase_context", "_plan", "_selection_data"], env)
        self.base = self.env["ancestor_query_from_context"](
            self.root, producer=self.producer, setup=self.setup, reader_reference={},
            context=self, limits=self.limits)
        for name, raw in [(Q.LEAN_TEMPLATE_PATHS[1], TEMPLATE.encode()),
                          (Q.PARENT_DELTA_TEMPLATE, DELTA_TEMPLATE.encode())]:
            self.put(name, raw)

    @staticmethod
    def reference(ref):
        Q.exact(ref, {"path", "bytes", "sha256"}, "SYNTHETIC_REFERENCE_FIELDS")
        Q.need(type(ref["bytes"]) is int and ref["bytes"] >= 0 and
               re.fullmatch("[0-9a-f]{64}", ref["sha256"]) is not None, "SYNTHETIC_REFERENCE")
        return ref

    @staticmethod
    def relative(value):
        Q.need(type(value) is str and value and not value.startswith("/")
               and "\\" not in value and ":" not in value
               and all(part not in {"", ".", ".."} for part in value.split("/")), "SYNTHETIC_RELATIVE")
        return value

    def put(self, name, value):
        raw = value if type(value) is bytes else Q.canonical(value) + b"\n"
        self.files[name] = raw
        return {"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def read_bound(self, root, ref, **kwargs):
        self.reference(ref)
        raw = self.files[ref["path"]]
        Q.need(len(raw) == ref["bytes"] and hashlib.sha256(raw).hexdigest() == ref["sha256"],
               "SYNTHETIC_BOUND_BYTES_CHANGED")
        return raw

    def relative_path(self, path):
        return MemoryWindowsPath(path).relative_to(self.root).as_posix()

    def read_file(self, path, **kwargs):
        raw = self.files[self.relative_path(path)]
        return raw, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def root_reference(self, root, path):
        name = self.relative_path(path)
        raw = self.files[name]
        return {"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    @staticmethod
    def ordered(refs):
        by_path = {}
        for ref in refs:
            if ref["path"] in by_path:
                Q.need(by_path[ref["path"]] == ref, "SYNTHETIC_REF_CONFLICT")
            by_path[ref["path"]] = ref
        return [by_path[key] for key in sorted(by_path)]

    def directory(self, name):
        return "work/session/SYN/main/" + name + "/"

    def query(self, name, *, file=True):
        q = copy.deepcopy(self.base)
        if file:
            q = Q.query_with_file_encoding(q, (self.root / (self.directory(name) + "query.json")).as_posix())
        return q

    def bind(self, name, q, phase=None):
        directory = self.directory(name)
        qref = self.put(directory + "query.json", q)
        if phase is None:
            phase = {"schema": self.env["ANCESTOR_PHASE_SCHEMA"], "mode": "DISCOVER",
                     "discovery_build_id": None, "discovery_query": None,
                     "discovery_target": None, "discovery_stdout": None, "before": None}
        value = {"schema": self.env["ANCESTOR_TASK_SCHEMA"], "query": qref,
                 "phase_context": self.put(directory + "phase_context.json", phase),
                 "basis": self.put(directory + "basis.json", self.basis),
                 "reader_toolchain": self.put(directory + "reader.json", {}),
                 "reader_setup": self.put(directory + "setup.json", self.setup),
                 "producer": self.put(directory + "producer.json", self.producer)}
        source = self.put("work/session/SYN/" + name + "/bounded_inspector.lean", Q.render_target(TEMPLATE, q).encode())
        return value, source

    def plan(self, value, source):
        self.plan_calls += 1
        return self.env["_plan"](self.root, binding_value=value, build_kind="LEAN_FILE",
            target=source["path"], source_fingerprint=source["sha256"], context=self,
            derived_basis=self.basis, prepared_setup=self.setup)

    def replay(self, *, file=True):
        original = self.query("DISCOVER", file=file)
        original_binding, original_source = self.bind("DISCOVER", original)
        before = self.put(self.directory("REPLAY") + "before.json", {
            "schema": "BOUNDED_ANCESTOR_KERNEL_INPUTS_V2", "closure_sha256": "a" * 64})
        q = {**original, "mode": "REPLAY", "expected_closure_sha256": "a" * 64,
             "before_snapshot_sha256": before["sha256"]}
        if file:
            q = Q.query_with_file_encoding(q, (self.root / (self.directory("REPLAY") + "query.json")).as_posix())
        phase = {"schema": self.env["ANCESTOR_PHASE_SCHEMA"], "mode": "REPLAY",
                 "discovery_build_id": "B-SYNTHETIC-DISCOVER", "discovery_query": original_binding["query"],
                 "discovery_target": original_source,
                 "discovery_stdout": self.put(".coord/build_exit/B-SYNTHETIC-DISCOVER.stdout", b"synthetic output"),
                 "before": before}
        value, source = self.bind("REPLAY", q, phase)
        return q, value, source, original, phase

    def preparer(self):
        def write(root, name, value, raw=False):
            data = value if raw else Q.canonical(value) + b"\n"
            if name in self.files:
                Q.need(self.files[name] == data, "SYNTHETIC_IMMUTABLE_WRITE")
            return self.put(name, data)

        def capture(root, observation, schema):
            self.capture_calls += 1
            return {"schema": schema, "closure_sha256": observation["closure_sha256"], "packages": {}}

        capsule = NS(**self.env)
        capsule.headers = self.headers
        capsule.ancestor_reference_fields = self.env["_reference_fields"]
        capsule.validate_ancestor_phase_ledger = lambda conn, root, value: None
        capsule._plan = lambda root, **kw: self.plan(kw["binding_value"], self.root_reference(root, root / kw["target"]))
        service = NS(
            _directory=lambda task, kind: "work/session/SYN/" + task + "/",
            _folder=lambda *args: None, _write=write,
            _card=lambda task, kind, target, directory, refs: {"task_id": task, "target": target, "references": refs},
            _proposal=lambda root, directory, card: write(root, directory + "admission.json", [{"op": "CREATE_FOLLOWUP_TASK", "record": card}]),
        )
        env = dict(
            capsule=capsule, service=service, inputs=self.inputs, ancestor_query=Q,
            ancestor=NS(**vars(Q), capture_inputs=capture, SNAPSHOT_SCHEMA_V2="BOUNDED_ANCESTOR_KERNEL_INPUTS_V2"),
            need=Q.need, _ancestor_main_directory=lambda task: self.directory(task),
            _producer_engineering_unpaid=lambda *args: [], _compact_observation=lambda value: value,
            _write_producer=lambda root, directory, value: (write(root, directory + "producer.json", value),
                                                          write(root, directory + "producer-evidence.json", {})),
            _write_receipt=write, ANCESTOR_PACKAGE_SCHEMA="LEAN_ANCESTOR_PREPARATION_V1",
        )
        fn = real_functions(IMPLEMENTATION_DIR / "certification_observe.py", ["_prepare_ancestor"], env)["_prepare_ancestor"]
        return fn, env


class QueryFileTransportTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def test_01_legacy_render_bytes_v1_v2_v3_and_delta_are_unchanged(self):
        v1 = {k: copy.deepcopy(v) for k, v in self.f.base.items() if k not in {"encoding", "wire_encoding"}}
        v1["schema"] = Q.QUERY_SCHEMA
        # Force multiple Unicode-bearing chunks and escape handling.
        v1["import_artifacts"][0]["olean_parts"] = ["C:/" + "甲\\乙" * 3000 + "/Test.olean"]
        v2 = OLD.query_with_chunked_encoding(v1)
        v3 = OLD.query_with_compact_wire(v2)
        for query in (v1, v2, v3):
            template = TEMPLATE if query["schema"] == Q.QUERY_SCHEMA_V3 else "import Lean\n__RUN_COMMAND__\n"
            self.assertEqual(Q.render_target(template, query).encode(), OLD.render_target(template, query).encode())
        declarations = {"Test.Leaf.helper": {"name_components": ["Test", "Leaf", "helper"],
                         "declaring_module": "Test.Leaf", "kind": "theorem"}}
        delta = OLD.parent_delta_query(v3, "b" * 64, declarations)
        self.assertEqual(Q.render_target(DELTA_TEMPLATE, delta), OLD.render_target(DELTA_TEMPLATE, delta))

    def test_02_file_footer_is_small_and_binds_exact_path_size_digest_and_reader(self):
        q = self.f.query("DISCOVER")
        q["import_artifacts"][0]["olean_parts"] = ["C:/" + "甲乙" * 10000 + "/Test.olean"]
        source = Q.render_target(TEMPLATE, q)
        self.assertLess(len(source.encode()), 1400)
        self.assertNotIn("FPGAncestorQueryChunk", source)
        self.assertNotIn("甲乙", source)
        self.assertIn("IO.FS.readBinFile " + json.dumps(q["encoding"]["path"], ensure_ascii=False), source)
        self.assertIn("raw.size != " + str(len(Q.canonical(q)) + 1), source)
        self.assertIn("raw[raw.size - 1]! != 10", source)
        self.assertIn("String.fromUTF8? (raw.extract 0 (raw.size - 1))", source)
        self.assertIn('FPG.BoundedAncestor.run queryJson "' + Q.digest(q) + '"', source)
        self.assertEqual((Q.canonical(q) + b"\n")[:-1].decode("utf-8"), Q.canonical(q).decode("utf-8"))

    def test_03_unknown_encoding_wrong_schema_extra_fields_and_unsafe_paths_rejected(self):
        good = self.f.query("DISCOVER")
        variants = []
        bad = copy.deepcopy(good); bad["encoding"]["schema"] = "UNKNOWN"; variants.append(bad)
        bad = copy.deepcopy(good); bad["encoding"]["sha256"] = "c" * 64; variants.append(bad)
        bad = copy.deepcopy(good); bad["schema"] = Q.QUERY_SCHEMA_V2; bad.pop("wire_encoding"); variants.append(bad)
        for path in ("query.json", "/query.json", "C:query.json", "C:/x/../query.json", "C:/x//query.json",
                     "C:/x/./query.json", "C:/x/query.json:stream", "C:\\x\\query.json", "//server/share/query.json",
                     "C:/x /query.json", "C:/x./query.json", "C:/x/\x00query.json"):
            bad = copy.deepcopy(good); bad["encoding"]["path"] = path; variants.append(bad)
        for bad in variants:
            with self.subTest(encoding=bad["encoding"]), self.assertRaises(Q.AncestorKernelError):
                Q.query_checked(bad)
        delta = {**good, "schema": Q.PARENT_DELTA_QUERY_SCHEMA, "mode": "DELTA",
                 "parent_scope_sha256": "b" * 64, "parent_cutoffs": []}
        with self.assertRaisesRegex(Q.AncestorKernelError, "PARENT_DELTA_CHUNKED_ONLY"):
            Q.query_checked(delta)

    def test_04_real_planner_accepts_exact_bound_file_and_keeps_query_in_input_vector(self):
        q = self.f.query("DISCOVER")
        value, source = self.f.bind("DISCOVER", q)
        selected = self.f.plan(value, source)
        self.assertIn({"location": "repository", **value["query"]}, selected["files"])
        self.assertEqual(selected["query_sha256"], Q.digest(q))
        self.assertEqual(selected["source"], source)
        self.assertFalse(selected["mathematical_acceptance"])
        self.assertFalse(selected["parent_l2_qualified"])

    def test_05_real_planner_rejects_file_redirect_and_underived_math_query(self):
        changes = [lambda q: q["encoding"].update(path="C:/work/群论样例/foreign/query.json"),
                   lambda q: q.update(requested_roots=["Test.Leaf.other"]),
                   lambda q: q["import_artifacts"][0].update(olean_parts=["C:/different/Test.olean"])]
        for change in changes:
            fixture = Fixture(); q = fixture.query("DISCOVER"); change(q)
            value, source = fixture.bind("DISCOVER", q)
            with self.subTest(change=change), self.assertRaisesRegex(Q.AncestorKernelError, "ANCESTOR_COMPLETE_PRODUCER_QUERY"):
                fixture.plan(value, source)

    def test_06_real_planner_rejects_missing_extra_lf_or_reformatted_frozen_json(self):
        for mutate in (lambda raw: raw[:-1], lambda raw: raw + b"\n", lambda raw: raw[:-1] + b"\r\n",
                       lambda raw: b" " + raw, lambda raw: json.dumps(json.loads(raw), indent=2).encode() + b"\n"):
            fixture = Fixture(); q = fixture.query("DISCOVER"); value, source = fixture.bind("DISCOVER", q)
            # Rebind the deliberately invalid format: refusal must not rely only on a stale SHA.
            value["query"] = fixture.put(value["query"]["path"], mutate(fixture.files[value["query"]["path"]]))
            with self.subTest(mutate=mutate), self.assertRaisesRegex(Q.AncestorKernelError, "ANCESTOR_QUERY_VERSION"):
                fixture.plan(value, source)

    def test_07_changed_bound_query_or_source_fails_closed(self):
        for target in ("query", "source"):
            fixture = Fixture(); q = fixture.query("DISCOVER"); value, source = fixture.bind("DISCOVER", q)
            ref = value["query"] if target == "query" else source
            fixture.files[ref["path"]] += b" "
            with self.subTest(target=target), self.assertRaises(Q.AncestorKernelError):
                fixture.plan(value, source)

    def test_08_file_replay_rebinds_only_its_own_path_and_preserves_math(self):
        q, value, source, original, phase = self.f.replay(file=True)
        returned, refs = self.f.env["ancestor_phase_context"](self.f.root, value, q)
        self.assertEqual(returned, phase)
        self.assertIn(phase["discovery_query"], refs)
        self.assertNotEqual(q["encoding"]["path"], original["encoding"]["path"])
        self.f.plan(value, source)
        for field in ("requested_roots", "target_modules", "import_artifacts", "limits", "wire_encoding"):
            self.assertEqual(q[field], original[field])

    def test_09_replay_rejects_math_changes_and_transport_switches(self):
        changes = [lambda q: q.update(requested_roots=["Test.Leaf.other"]),
                   lambda q: q["limits"].update(max_declarations=1001),
                   lambda q: q["import_artifacts"][0].update(olean_parts=["C:/different/Test.olean"]),
                   lambda q: q.update(encoding={"schema": Q.CHUNK_ENCODING_SCHEMA, "chunk_characters": Q.CHUNK_CHARACTERS})]
        for change in changes:
            fixture = Fixture(); q, value, source, original, phase = fixture.replay(file=True)
            q = copy.deepcopy(q); change(q)
            Q.query_checked(q)
            with self.subTest(change=change), self.assertRaises(Q.AncestorKernelError):
                fixture.env["ancestor_phase_context"](fixture.root, value, q)
        fixture = Fixture(); q, value, source, original, phase = fixture.replay(file=False)
        q = Q.query_with_file_encoding(q, (fixture.root / value["query"]["path"]).as_posix())
        with self.assertRaisesRegex(Q.AncestorKernelError, "ANCESTOR_REPLAY_TRANSPORT_CHANGED"):
            fixture.env["ancestor_phase_context"](fixture.root, value, q)

    def test_10_replay_rejects_old_or_foreign_file_paths_and_changed_discovery_binding(self):
        q, value, source, original, phase = self.f.replay(file=True)
        wrong = copy.deepcopy(q); wrong["encoding"]["path"] = original["encoding"]["path"]
        with self.assertRaisesRegex(Q.AncestorKernelError, "ANCESTOR_FILE_QUERY_PATH"):
            self.f.env["ancestor_phase_context"](self.f.root, value, wrong)
        tampered = copy.deepcopy(original); tampered["encoding"]["path"] = "C:/other/query.json"
        phase["discovery_query"] = self.f.put(phase["discovery_query"]["path"], tampered)
        value["phase_context"] = self.f.put(value["phase_context"]["path"], phase)
        with self.assertRaisesRegex(Q.AncestorKernelError, "ANCESTOR_DISCOVERY_FILE_QUERY_PATH"):
            self.f.env["ancestor_phase_context"](self.f.root, value, q)

    def test_11_real_preparer_creates_explicit_file_query_before_render_and_plan(self):
        fn, env = self.f.preparer()
        task = "TASK-SYNTHETIC-ANCESTOR-DISCOVER"
        result = fn(self.f.root, None, task_id=task, producer=self.f.producer,
                    reader_ref=self.f.put("work/session/SYN/reader.json", {}), limits=self.f.limits, discovery=None)
        package = Q.strict_json(self.f.read_bound(self.f.root, result["package"]))
        q = Q.strict_json(self.f.read_bound(self.f.root, package["binding"]["query"]))
        self.assertTrue(Q.uses_query_file(q))
        self.assertEqual(q["encoding"]["path"], (self.f.root / package["binding"]["query"]["path"]).as_posix())
        self.assertEqual(self.f.read_bound(self.f.root, package["source"]), Q.render_target(TEMPLATE, q).encode())
        self.assertEqual(self.f.plan_calls, 1)
        self.assertFalse(result["native_execution"])
        self.assertFalse(result["ancestor_kernel_qualified"])

    def test_12_real_preparer_preserves_legacy_replay_and_relocates_file_replay(self):
        for file in (False, True):
            fixture = Fixture(); original = fixture.query("DISCOVER", file=file)
            old_binding, old_source = fixture.bind("DISCOVER", original)
            stdout = fixture.put(".coord/build_exit/B-SYNTHETIC-DISCOVER.stdout", b"synthetic output")
            discovery = {"query": original, "package": {"binding": old_binding, "source": old_source},
                         "parsed": {"closure_sha256": "a" * 64},
                         "native": {"row": {"build_id": "B-SYNTHETIC-DISCOVER"}, "stdout": stdout}}
            fn, env = fixture.preparer()
            result = fn(fixture.root, None, task_id="TASK-SYNTHETIC-ANCESTOR-REPLAY", producer=fixture.producer,
                        reader_ref=old_binding["reader_toolchain"], limits=fixture.limits, discovery=discovery)
            package = Q.strict_json(fixture.read_bound(fixture.root, result["package"]))
            q = Q.strict_json(fixture.read_bound(fixture.root, package["binding"]["query"]))
            self.assertEqual(Q.uses_query_file(q), file)
            self.assertEqual(fixture.capture_calls, 1)
            self.assertEqual(fixture.plan_calls, 1)
            if file:
                self.assertNotEqual(q["encoding"]["path"], original["encoding"]["path"])
            else:
                self.assertEqual(Q.render_target(TEMPLATE, q), OLD.render_target(TEMPLATE, q))
            fixture.env["ancestor_phase_context"](fixture.root, package["binding"], q)


if __name__ == "__main__":
    print("ANCESTOR_TRANSPORT_TEST_LOADED_SOURCES " + json.dumps(loaded_source_report(), ensure_ascii=False), flush=True)
    unittest.main(verbosity=2)
