"""Focused tests of bounded native wire and evidence obligations.
Fixtures are parser fixtures, never asserted to be real Lean proofs.
"""
from __future__ import annotations
from copy import deepcopy
from pathlib import Path
import importlib.util
import json
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ancestor_kernel_under_test", HERE / "ancestor_kernel.py")
ak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ak)

LIMITS = dict(max_declarations=20, max_edges=100, max_expression_nodes=50,
              max_total_expression_nodes=1000, max_record_bytes=100000,
              max_batch_bytes=1000000, max_import_modules=10, max_regions=30)


def query():
    return dict(schema=ak.QUERY_SCHEMA, mode="DISCOVER", requested_roots=["A.consumer"],
                target_modules=["A"], limits=deepcopy(LIMITS),
                import_artifacts=[dict(module="A", olean_parts=["C:/root/A.olean"]),
                                  dict(module="Init.Prelude", olean_parts=["C:/root/Init/Prelude.olean"])],
                expected_closure_sha256=None, before_snapshot_sha256=None)


def declaration(i, name, module, kind, typ, body, structural=None):
    has_body = kind in {"definition", "theorem", "opaque"}
    return dict(record="declaration", id=i, name=name, name_components=name.split("."),
                module=module, kind=kind, type=typ, body=body, structural=structural or [],
                mutual=[i] if has_body else [], constructors=[], inductive=None,
                rule_constructors=[], has_body=has_body, scan_nodes=2 if has_body else 1,
                type_checked=False, body_checked=False if has_body else None,
                structural_checked=False)


def fixture(q=None):
    q = deepcopy(q or query())
    modules = [
        dict(record="module", id=0, module="Init.Prelude",
             artifacts=[dict(path="C:/root/Init/Prelude.olean", mapped_bytes=4096, is_memory_mapped=True)],
             imports=[]),
        dict(record="module", id=1, module="A",
             artifacts=[dict(path="C:/root/A.olean", mapped_bytes=4096, is_memory_mapped=True)],
             imports=[dict(module="Init.Prelude", import_all=False, exported=True, meta=False)]),
    ]
    rows = [
        declaration(0, "propext", 0, "axiom", [], []),
        declaration(1, "A.parent", 1, "theorem", [0], [0], [1]),
        declaration(2, "A.consumer", 1, "theorem", [0], [1], [2]),
    ]
    return q, modules, rows


def wire(q, modules, rows):
    replay = q["mode"] == "REPLAY"
    rows = deepcopy(rows)
    for row in rows:
        row["type_checked"] = row["structural_checked"] = replay
        row["body_checked"] = replay if row["has_body"] else None
    edges = sum(len(r[k]) for r in rows for k in ("type", "body", "structural"))
    expr = sum(r["scan_nodes"] for r in rows)
    header = dict(record="header", schema=ak.WIRE_SCHEMA, query_sha256=ak.digest(q),
                  mode=q["mode"], requested_roots=q["requested_roots"], limits=q["limits"],
                  trust_level=0, scope=ak.SCOPE, proof_expression_serialized=False)
    phases = [dict(record="phase", phase="IMPORT_FINISHED", imported_module_count=len(modules),
                   mapped_region_count=len(modules)),
              dict(record="phase", phase="CLOSURE_FINISHED", declaration_count=len(rows),
                   edge_count=edges, expression_nodes=expr, required_module_count=len(modules))]
    if replay:
        phases += [dict(record="phase", phase=n) for n in
                   ("EMPTY_KERNEL_REPLAY_STARTED", "EMPTY_KERNEL_REPLAY_FINISHED")]
    ids = {r["name"]: r["id"] for r in rows}
    footer = dict(record="footer", schema=ak.WIRE_SCHEMA, complete=True, fresh_kernel_replay=replay,
                  declaration_count=len(rows), module_count=len(modules), edge_count=edges,
                  expression_nodes=expr, required_roots=[ids[n] for n in q["requested_roots"]],
                  imported_extras_paid=False, replay_backend=ak.BACKEND,
                  structural_cycle_policy=ak.CYCLE_POLICY)
    return "\n".join(ak.PREFIX + json.dumps(r, separators=(",", ":")) for r in
                     [header, *phases, *modules, *rows, footer]) + "\n"


def make_replay(q, mods, rows):
    observed = ak.parse_output(wire(q, mods, rows), query=q, require_replay=False)
    q = deepcopy(q)
    q.update(mode="REPLAY", expected_closure_sha256=observed["closure_sha256"],
             before_snapshot_sha256="a" * 64)
    return q, mods, rows


def reference(path, sha="a"):
    return dict(path=path, sha256=sha * 64, bytes=1)


def snapshot(observation):
    snap = dict(schema=ak.SNAPSHOT_SCHEMA, captured_at="2026-11-17T00:00:00+00:00",
                closure_sha256=observation["closure_sha256"],
                artifacts_by_module={m: [reference(m + ".olean")] for m in observation["modules"]},
                module_sources={m: reference(m + ".lean") for m in observation["modules"]},
                root_inputs=[reference(p) for p in ak.ROOT_INPUTS],
                toolchain_artifacts=[reference("C:/toolchain/bin/lean.exe")],
                implementation=[reference(p) for p in ak.IMPLEMENTATION_PATHS],
                packages={"mathlib": dict(head="d" * 40, locked_revision="d" * 40,
                   lock_entry_sha256="f" * 64, observed_dirty=[], applicable_dirty=[])})
    snap["relevant_sha256"] = ak.digest(ak.snapshot_relevant_payload(snap))
    return snap


class WireTests(unittest.TestCase):
    def parse(self, q, mods, rows, **kwargs):
        return ak.parse_output(wire(q, mods, rows), query=q, **kwargs)

    def test_discovery_never_pays_replay(self):
        q, mods, rows = fixture()
        with self.assertRaisesRegex(ak.AncestorKernelError, "DISCOVERY_IS_NOT_REPLAY"):
            self.parse(q, mods, rows)
        p = self.parse(q, mods, rows, require_replay=False)
        self.assertFalse(p["complete_required_ancestor_acceptance"])
        self.assertFalse(p["fresh_kernel_replay"])

    def test_positive_consumer_has_actual_body_path(self):
        q, mods, rows = make_replay(*fixture())
        p = self.parse(q, mods, rows)
        self.assertEqual(p["declarations"]["A.consumer"]["body_dependencies"], ["A.parent"])
        self.assertNotIn("A.parent", p["declarations"]["A.consumer"]["type_dependencies"])
        self.assertTrue(p["fresh_kernel_replay"])
        self.assertFalse(p["complete_required_ancestor_acceptance"])

    def test_parent_edge_change_invalidates_discovery(self):
        q, mods, rows = make_replay(*fixture())
        rows[1]["body"] = []
        with self.assertRaisesRegex(ak.AncestorKernelError, "CLOSURE_CHANGED"):
            self.parse(q, mods, rows)

    def test_missing_ancestor_reference_rejected(self):
        q, mods, rows = fixture()
        rows[2]["body"] = [8]
        with self.assertRaisesRegex(ak.AncestorKernelError, "EDGE:body"):
            self.parse(q, mods, rows, require_replay=False)

    def test_unrelated_ancestor_inventory_rejected(self):
        q, mods, rows = fixture()
        rows.append(declaration(3, "A.unrelated", 1, "theorem", [], [], [3]))
        with self.assertRaisesRegex(ak.AncestorKernelError, "UNRELATED_OR_UNREACHABLE"):
            self.parse(q, mods, rows, require_replay=False)

    def test_unpaid_body_cycle_rejected(self):
        q, mods, rows = fixture()
        rows[1]["body"] = [2]
        with self.assertRaisesRegex(ak.AncestorKernelError, "CYCLIC_TYPE_OR_BODY"):
            self.parse(q, mods, rows, require_replay=False)

    def test_mutual_field_cannot_waive_body_cycle(self):
        q, mods, rows = fixture()
        rows[1]["body"] = [2]
        rows[1]["mutual"] = rows[2]["mutual"] = [1, 2]
        rows[1]["structural"] = rows[2]["structural"] = [1, 2]
        with self.assertRaisesRegex(ak.AncestorKernelError, "CYCLIC_TYPE_OR_BODY"):
            self.parse(q, mods, rows, require_replay=False)

    def test_missing_structural_parent_rejected(self):
        q, mods, rows = fixture()
        rows[1]["structural"] = []
        with self.assertRaisesRegex(ak.AncestorKernelError, "MISSING_STRUCTURAL"):
            self.parse(q, mods, rows, require_replay=False)

    def test_kernel_inductive_structural_cycle_is_retained(self):
        q, mods, rows = fixture()
        rows[0] = declaration(0, "Bool", 0, "inductive", [], [], [0, 3])
        rows[0]["mutual"], rows[0]["constructors"] = [0], [3]
        ctor = declaration(3, "Bool.false", 0, "constructor", [0], [], [0])
        ctor["inductive"] = 0
        rows.append(ctor)
        q, mods, rows = make_replay(q, mods, rows)
        parsed = self.parse(q, mods, rows)
        self.assertEqual(parsed["declarations"]["Bool"]["constructors"], ["Bool.false"])
        self.assertTrue(parsed["declarations"]["Bool.false"]["structural_checked"])

    def test_wrong_constructor_group_rejected(self):
        q, mods, rows = fixture()
        rows[0] = declaration(0, "Bool", 0, "inductive", [], [], [0, 3])
        rows[0]["mutual"], rows[0]["constructors"] = [0], [3]
        ctor = declaration(3, "Bool.false", 0, "constructor", [0], [], [0])
        ctor["inductive"] = 1
        rows.append(ctor)
        with self.assertRaisesRegex(ak.AncestorKernelError, "CONSTRUCTOR"):
            self.parse(q, mods, rows, require_replay=False)

    def test_nonstandard_axiom_rejected(self):
        q, mods, rows = fixture()
        rows[0]["name"] = "sorryAx"
        rows[0]["name_components"] = ["sorryAx"]
        with self.assertRaisesRegex(ak.AncestorKernelError, "NONSTANDARD_AXIOM"):
            self.parse(q, mods, rows, require_replay=False)

    def test_body_presence_must_match_kind(self):
        q, mods, rows = fixture()
        rows[1]["has_body"] = False
        with self.assertRaisesRegex(ak.AncestorKernelError, "BODY_PRESENCE"):
            self.parse(q, mods, rows, require_replay=False)

    def test_impossible_zero_scan_refused(self):
        q, mods, rows = fixture()
        rows[1]["scan_nodes"] = 0
        with self.assertRaisesRegex(ak.AncestorKernelError, "SCAN_NODES"):
            self.parse(q, mods, rows, require_replay=False)

    def test_truncated_native_run_refused(self):
        q, mods, rows = fixture()
        raw = wire(q, mods, rows).splitlines()[:-1]
        with self.assertRaisesRegex(ak.AncestorKernelError, "INCOMPLETE_FOOTER"):
            ak.parse_output("\n".join(raw), query=q, require_replay=False)

    def test_compiler_error_is_not_wire_success(self):
        q, mods, rows = fixture()
        with self.assertRaisesRegex(ak.AncestorKernelError, "NON_WIRE_OUTPUT"):
            ak.parse_output(wire(q, mods, rows) + "error: rejected\n", query=q, require_replay=False)

    def test_budget_refusal(self):
        q, mods, rows = fixture()
        q["limits"]["max_edges"] = 1
        with self.assertRaisesRegex(ak.AncestorKernelError, "CLOSURE_BUDGET"):
            self.parse(q, mods, rows, require_replay=False)

    def test_actual_region_mismatch_refused(self):
        q, mods, rows = fixture()
        mods[1]["artifacts"][0]["path"] = "C:/other/A.olean"
        with self.assertRaisesRegex(ak.AncestorKernelError, "ACTUAL_REGION_QUERY"):
            self.parse(q, mods, rows, require_replay=False)

    def test_duplicate_json_key_refused(self):
        with self.assertRaisesRegex(ak.AncestorKernelError, "DUPLICATE_JSON_KEY"):
            ak.strict_json('{"x":1,"x":2}')

    def test_boolean_cannot_masquerade_as_trust_level_zero(self):
        q, mods, rows = fixture()
        raw = wire(q, mods, rows).replace('"trust_level":0', '"trust_level":false')
        with self.assertRaisesRegex(ak.AncestorKernelError, "HEADER_QUERY_BINDING"):
            ak.parse_output(raw, query=q, require_replay=False)

    def test_fresh_footer_flag_cannot_be_integer_one(self):
        q, mods, rows = make_replay(*fixture())
        raw = wire(q, mods, rows).replace('"fresh_kernel_replay":true', '"fresh_kernel_replay":1')
        with self.assertRaisesRegex(ak.AncestorKernelError, "COMPLETE_FOOTER"):
            ak.parse_output(raw, query=q)

    def test_renderer_canonical_across_dictionary_order(self):
        q = query()
        reordered = {k: q[k] for k in reversed(q)}
        reordered["limits"] = {k: q["limits"][k] for k in reversed(q["limits"])}
        template = "import Lean\n__RUN_COMMAND__\n"
        self.assertEqual(ak.render_target(template, q), ak.render_target(template, reordered))

    def test_raw_type_root_components_cannot_drift(self):
        q, mods, rows = fixture()
        rows[2]["name_components"] = ["A", "different"]
        with self.assertRaisesRegex(ak.AncestorKernelError, "ROOT_COMPONENT_IDENTITY"):
            self.parse(q, mods, rows, require_replay=False)


class InputTests(unittest.TestCase):
    def setUp(self):
        q, mods, rows = fixture()
        self.observation = ak.parse_output(wire(q, mods, rows), query=q, require_replay=False)
        self.before = snapshot(self.observation)
        self.after = deepcopy(self.before)

    def validate(self, current=None):
        with patch.object(ak, "capture_inputs", return_value=current or self.before):
            return ak.validate_input_snapshots(Path("."), self.observation, self.before, self.after)

    def test_current_source_parent_change_invalidates(self):
        current = deepcopy(self.before)
        current["module_sources"]["A"]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ak.AncestorKernelError, "CURRENT_RELEVANT"):
            self.validate(current)

    def test_current_olean_change_invalidates(self):
        current = deepcopy(self.before)
        current["artifacts_by_module"]["A"][0]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ak.AncestorKernelError, "CURRENT_RELEVANT"):
            self.validate(current)

    def test_dirty_mathlib_relevant_change_invalidates(self):
        current = deepcopy(self.before)
        current["packages"]["mathlib"]["applicable_dirty"] = [dict(path="Mathlib/A.lean")]
        with self.assertRaisesRegex(ak.AncestorKernelError, "CURRENT_RELEVANT"):
            self.validate(current)

    def test_unrelated_current_doc_drift_is_reported_not_paid(self):
        current = deepcopy(self.before)
        current["packages"]["mathlib"]["observed_dirty"] = [dict(path="docs/README.md")]
        actual = self.validate(current)
        self.assertEqual(actual["packages"]["mathlib"]["observed_dirty"],
                         [dict(path="docs/README.md")])

    def test_package_head_change_invalidates(self):
        current = deepcopy(self.before)
        current["packages"]["mathlib"]["head"] = "b" * 40
        with self.assertRaisesRegex(ak.AncestorKernelError, "CURRENT_RELEVANT"):
            self.validate(current)

    def test_before_after_cache_identity_mismatch(self):
        self.after["artifacts_by_module"]["A"][0]["sha256"] = "b" * 64
        self.after["relevant_sha256"] = ak.digest(ak.snapshot_relevant_payload(self.after))
        with self.assertRaisesRegex(ak.AncestorKernelError, "BEFORE_AFTER_RELEVANT"):
            self.validate()

    def test_dirty_changes_during_native_run_refused(self):
        self.after["packages"]["mathlib"]["observed_dirty"] = [dict(path="docs/README.md")]
        with self.assertRaisesRegex(ak.AncestorKernelError, "DIRTY_INPUT_CHANGED_DURING_RUN"):
            self.validate()

    def test_unprotected_caller_dictionary_is_not_evidence(self):
        with self.assertRaisesRegex(ak.AncestorKernelError, "MAIN_PROTECTED"):
            ak.read_ref(Path("."), reference("work/private/fake.json"), main=True)

    def test_snapshot_with_omitted_module_refused(self):
        del self.after["module_sources"]["A"]
        self.after["relevant_sha256"] = ak.digest(ak.snapshot_relevant_payload(self.after))
        with self.assertRaisesRegex(ak.AncestorKernelError, "SNAPSHOT_MODULES"):
            self.validate()

    def test_parser_success_alone_remains_unpaid(self):
        self.assertFalse(self.observation["complete_required_ancestor_acceptance"])



class ChunkEncodingTests(unittest.TestCase):
    """Encoding-only fixtures; none run Lean or certify a mathematical claim."""

    @staticmethod
    def root():
        return next(p for p in HERE.parents
                    if (p / "tools/coordinator/bounded_ancestor_kernel.lean").is_file())

    def chunked(self, q=None):
        return ak.query_with_chunked_encoding(deepcopy(q or query()))

    def decode(self, rendered, q):
        lines = [line for line in rendered.splitlines()
                 if line.startswith("private def FPGAncestorQueryChunk")]
        symbols, chunks = [], []
        for i, line in enumerate(lines):
            symbol = "FPGAncestorQueryChunk" + str(i).zfill(4)
            prefix = "private def " + symbol + " : String := "
            self.assertTrue(line.startswith(prefix))
            symbols.append(symbol)
            chunks.append(json.loads(line[len(prefix):]))
        self.assertTrue(chunks)
        self.assertTrue(all(len(c) == 8192 for c in chunks[:-1]))
        self.assertTrue(0 < len(chunks[-1]) <= 8192)
        self.assertEqual(rendered.count("FPG.BoundedAncestor.run (String.join ["), 1)
        call = ("FPG.BoundedAncestor.run (String.join [" + ", ".join(symbols) +
                "]) " + json.dumps(ak.digest(q)))
        self.assertIn(call, rendered)
        text = "".join(chunks)
        self.assertEqual(text.encode("utf-8"), ak.canonical(q))
        self.assertEqual(ak.strict_json(text), q)
        return chunks

    def test_explicit_upgrade_preserves_every_semantic_field_and_input(self):
        old = query()
        before = deepcopy(old)
        q = ak.query_with_chunked_encoding(old)
        self.assertEqual(old, before)
        self.assertEqual(q["schema"], ak.QUERY_SCHEMA_V2)
        self.assertEqual(q["encoding"], {
            "schema": ak.CHUNK_ENCODING_SCHEMA, "chunk_characters": 8192})
        for field in old:
            if field != "schema":
                self.assertEqual(q[field], old[field])
        with self.assertRaisesRegex(ak.AncestorKernelError, "CHUNKED_UPGRADE_REQUIRES_V1"):
            ak.query_with_chunked_encoding(q)

    def test_encoding_requires_exact_fields_types_and_fixed_character_bound(self):
        q = self.chunked()
        bads = [None, {}, {"schema": ak.CHUNK_ENCODING_SCHEMA},
                {**q["encoding"], "extra": True},
                {**q["encoding"], "schema": "UNKNOWN"}]
        for size in (0, -1, 8191, 8193, 16384, True, False, 8192.0, "8192", None):
            bads.append({**q["encoding"], "chunk_characters": size})
        for bad in bads:
            with self.subTest(encoding=bad):
                altered = deepcopy(q)
                altered["encoding"] = bad
                with self.assertRaisesRegex(ak.AncestorKernelError, "QUERY_ENCODING"):
                    ak.render_target("__RUN_COMMAND__", altered)
        for field in ("encoding", "requested_roots", "limits"):
            altered = deepcopy(q)
            del altered[field]
            with self.assertRaisesRegex(ak.AncestorKernelError, "QUERY_V2_FIELDS"):
                ak.query_checked(altered)
        altered = deepcopy(q)
        altered["extra"] = True
        with self.assertRaisesRegex(ak.AncestorKernelError, "QUERY_V2_FIELDS"):
            ak.query_checked(altered)

    def test_legacy_does_not_silently_select_chunking_or_accept_encoding(self):
        q = query()
        q["import_artifacts"][0]["olean_parts"] = ["C:/" + "x" * 20000 + "/A.olean"]
        template = "import Lean\n__RUN_COMMAND__\n"
        expected = template.replace("__RUN_COMMAND__", "run_cmd do\n  liftIO <| "
            "FPG.BoundedAncestor.run " + json.dumps(ak.canonical(q).decode("utf-8"),
            ensure_ascii=False) + " " + json.dumps(ak.digest(q)) + "\n")
        self.assertEqual(ak.render_target(template, q), expected)
        q["encoding"] = {"schema": ak.CHUNK_ENCODING_SCHEMA, "chunk_characters": 8192}
        with self.assertRaisesRegex(ak.AncestorKernelError, "QUERY_FIELDS"):
            ak.query_checked(q)

    def test_exact_chunk_boundaries_and_final_chunk_are_not_dropped(self):
        for wanted in (8191, 8192, 8193, 16384, 16385):
            with self.subTest(characters=wanted):
                q = self.chunked()
                q["import_artifacts"][0]["olean_parts"] = ["C:/A.olean"]
                pad = wanted - len(ak.canonical(q).decode("utf-8"))
                self.assertGreater(pad, 0)
                q["import_artifacts"][0]["olean_parts"] = ["C:/" + "x" * pad + "A.olean"]
                self.assertEqual(len(ak.canonical(q).decode("utf-8")), wanted)
                chunks = self.decode(ak.render_target("__RUN_COMMAND__", q), q)
                self.assertEqual(len(chunks), (wanted + 8191) // 8192)

    def test_unicode_controls_quotes_and_split_escape_sequences_roundtrip(self):
        q = self.chunked()
        dangerous = '群论样例/𝒢😀/e\u0301/"\\\n\r\t\b\f\x00/-- /__RUN_COMMAND__/'
        q["import_artifacts"][0]["olean_parts"] = ["C:/" + dangerous * 900 + "A.olean"]
        rendered = ak.render_target("import Lean\n__RUN_COMMAND__\n", q)
        chunks = self.decode(rendered, q)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(any(len(c.encode("utf-8")) > len(c) for c in chunks))
        self.assertNotIn("\x00", rendered)
        # Force a JSON escape's backslash to be the last character of a chunk.
        q = self.chunked()
        q["import_artifacts"][0]["olean_parts"] = ['C:/"/A.olean']
        text = ak.canonical(q).decode("utf-8")
        at = text.index('\\"', text.index('C:/'))
        padding = (8191 - at) % 8192
        q["import_artifacts"][0]["olean_parts"] = ['C:/' + 'x' * padding + '"/A.olean']
        chunks = self.decode(ak.render_target("__RUN_COMMAND__", q), q)
        self.assertTrue(chunks[0].endswith('\\'))

    def test_bad_unicode_and_template_sentinel_fail_closed(self):
        q = self.chunked()
        q["import_artifacts"][0]["olean_parts"] = ["C:/\ud800/A.olean"]
        with self.assertRaises(UnicodeEncodeError):
            ak.render_target("__RUN_COMMAND__", q)
        for template in ("", "__RUN_COMMAND____RUN_COMMAND__"):
            with self.assertRaisesRegex(ak.AncestorKernelError, "TEMPLATE_SENTINEL"):
                ak.render_target(template, self.chunked())

    def test_v2_dictionary_order_cannot_change_source_or_subject(self):
        q = self.chunked()
        other = {k: q[k] for k in reversed(q)}
        other["limits"] = {k:q["limits"][k] for k in reversed(q["limits"])}
        other["encoding"] = {k:q["encoding"][k] for k in reversed(q["encoding"])}
        self.assertEqual(ak.render_target("__RUN_COMMAND__", q),
                         ak.render_target("__RUN_COMMAND__", other))

    def test_v2_discovery_and_original_wire_identity_do_not_pay_replay(self):
        q, mods, rows = fixture(self.chunked())
        observed = ak.parse_output(wire(q, mods, rows), query=q, require_replay=False)
        self.assertFalse(observed["fresh_kernel_replay"])
        self.assertFalse(observed["complete_required_ancestor_acceptance"])
        with self.assertRaisesRegex(ak.AncestorKernelError, "DISCOVERY_IS_NOT_REPLAY"):
            ak.parse_output(wire(q, mods, rows), query=q)
        with self.assertRaisesRegex(ak.AncestorKernelError, "HEADER_QUERY_BINDING"):
            ak.parse_output(wire(query(), mods, rows), query=q, require_replay=False)

    def test_v2_replay_still_requires_exact_closure_and_existing_budget(self):
        q, mods, rows = make_replay(*fixture(self.chunked()))
        observed = ak.parse_output(wire(q, mods, rows), query=q)
        self.assertTrue(observed["fresh_kernel_replay"])
        self.assertFalse(observed["complete_required_ancestor_acceptance"])
        rows[1]["body"] = []
        with self.assertRaisesRegex(ak.AncestorKernelError, "CLOSURE_CHANGED"):
            ak.parse_output(wire(q, mods, rows), query=q)
        q, mods, rows = fixture(self.chunked())
        q["limits"]["max_edges"] = 1
        with self.assertRaisesRegex(ak.AncestorKernelError, "CLOSURE_BUDGET"):
            ak.parse_output(wire(q, mods, rows), query=q, require_replay=False)
        q["limits"]["max_edges"] = True
        with self.assertRaisesRegex(ak.AncestorKernelError, "POSITIVE_LIMITS"):
            ak.query_checked(q)

    def test_actual_accepted_kpr_v1_target_is_byte_identical(self):
        root = self.root()
        raw_query = (root / "work/session/R11-20261117/main/ancestor_inputs/replay01.query.json").read_bytes()
        old_target = (root / "work/session/R11-20261117/ancestor_kernel/replay01.lean").read_bytes()
        self.assertEqual(ak.hashlib.sha256(raw_query).hexdigest(),
                         "52d21dfa7065aed6086bb6a776be5b4666b626f45af52a59343ac8d2cdaaf6c5")
        self.assertEqual(ak.hashlib.sha256(old_target).hexdigest(),
                         "1eb340c94f58e9c81a4bc87c1b10d3f9ad89c50434f2b6fca5926256ea1b4ef1")
        q = ak.strict_json(raw_query)
        template = (root / ak.IMPLEMENTATION_PATHS[1]).read_text(encoding="utf-8")
        rendered = ak.render_target(template, q).encode("utf-8")
        self.assertEqual(len(rendered), len(old_target))
        self.assertTrue(rendered == old_target, "Accepted KPR V1 target bytes changed")

    def test_actual_large_query_retains_all_data_without_diagnostic_markers(self):
        root = self.root()
        raw = (root / "work/session/R11-20261117/main/p02_ancestor/upper01/discover02.query.json").read_bytes()
        self.assertEqual(ak.hashlib.sha256(raw).hexdigest(),
                         "9fe6ef710be6c3bf80f672250fd717972c9879592fe33092cd0004af71b82ddc")
        old = ak.strict_json(raw)
        q = self.chunked(old)
        template = (root / ak.IMPLEMENTATION_PATHS[1]).read_text(encoding="utf-8")
        rendered = ak.render_target(template, q)
        chunks = self.decode(rendered, q)
        self.assertEqual(len(chunks), 599)
        self.assertEqual(q["import_artifacts"], old["import_artifacts"])
        self.assertEqual(q["requested_roots"], old["requested_roots"])
        self.assertEqual(q["limits"], old["limits"])
        self.assertNotIn("BEFORE_JSON_PARSE", rendered)
        self.assertNotIn("AFTER_JSON_PARSE", rendered)
        self.assertTrue(rendered.startswith(template.split("__RUN_COMMAND__")[0]))



class CompactWireTests(unittest.TestCase):
    """Offline transport/validator fixtures; never native or math certification."""
    FIELDS = ("id", "name", "name_components", "module", "kind", "type", "body",
              "structural", "mutual", "constructors", "inductive", "rule_constructors",
              "has_body", "scan_nodes", "type_checked", "body_checked", "structural_checked")

    @staticmethod
    def root():
        return ChunkEncodingTests.root()

    def v3(self, q=None):
        q = deepcopy(q or query())
        if q["schema"] == ak.QUERY_SCHEMA:
            q = ak.query_with_chunked_encoding(q)
        return ak.query_with_compact_wire(q)

    def records(self, q, mods, rows):
        return [json.loads(line[len(ak.PREFIX):]) for line in wire(q, mods, rows).splitlines()]

    def encode_records(self, records, q):
        result = []
        for original in records:
            row = deepcopy(original)
            if row["record"] == "header":
                row["query_sha256"] = ak.digest(q)
            if row["record"] == "declaration":
                row = {"record": "declaration", "values": [row[k] for k in self.FIELDS]}
            result.append(ak.COMPACT_PREFIX + json.dumps(row, ensure_ascii=False, separators=(",", ":")))
        return ("\n".join(result) + "\n").encode("utf-8")

    def encoded(self, q, mods, rows):
        return self.encode_records(self.records(q, mods, rows), q)

    def compact_template(self):
        return (HERE / "bounded_ancestor_kernel_compact.lean").read_text(encoding="utf-8")

    def test_explicit_v3_preserves_all_v2_query_inputs(self):
        old = ak.query_with_chunked_encoding(query())
        before = deepcopy(old)
        q = self.v3(old)
        self.assertEqual(old, before)
        self.assertEqual(ak.COMPACT_DECLARATION_FIELDS, self.FIELDS)
        self.assertEqual(q["wire_encoding"], {
            "schema": "BOUNDED_ANCESTOR_DECLARATION_ARRAY_V1",
            "declaration_fields": list(self.FIELDS)})
        self.assertEqual({k:v for k,v in q.items() if k not in ("schema","wire_encoding")},
                         {k:v for k,v in old.items() if k != "schema"})
        for unsupported in (query(), q):
            with self.assertRaisesRegex(ak.AncestorKernelError, "COMPACT_UPGRADE_REQUIRES_V2"):
                ak.query_with_compact_wire(unsupported)
        self.assertEqual(ak.template_path(old), ak.IMPLEMENTATION_PATHS[1])
        self.assertEqual(ak.template_path(q), ak.IMPLEMENTATION_PATHS[2])

    def test_v3_encoding_schema_arity_order_types_and_unknown_fields(self):
        q = self.v3()
        bads = [None, {}, {**q["wire_encoding"],"extra":0},
                {**q["wire_encoding"],"schema":"UNKNOWN"}]
        for fields in (None, True, 17, {}, list(self.FIELDS[:-1]),
                       list(self.FIELDS)+["extra"], list(reversed(self.FIELDS)),
                       [False]+list(self.FIELDS[1:]), list(self.FIELDS[:-1])+[self.FIELDS[0]]):
            bads.append({**q["wire_encoding"],"declaration_fields":fields})
        for bad in bads:
            with self.subTest(wire_encoding=bad):
                altered=deepcopy(q);altered["wire_encoding"]=bad
                with self.assertRaisesRegex(ak.AncestorKernelError,"WIRE_ENCODING"):
                    ak.query_checked(altered)
        for field in ("wire_encoding","encoding","requested_roots"):
            altered=deepcopy(q);del altered[field]
            with self.assertRaisesRegex(ak.AncestorKernelError,"QUERY_V3_FIELDS"):
                ak.query_checked(altered)
        altered=deepcopy(q);altered["unexpected"]=1
        with self.assertRaisesRegex(ak.AncestorKernelError,"QUERY_V3_FIELDS"):
            ak.query_checked(altered)
        altered=deepcopy(q);altered["encoding"]["chunk_characters"]=8192.0
        with self.assertRaisesRegex(ak.AncestorKernelError,"QUERY_ENCODING"):
            ak.query_checked(altered)
        altered=deepcopy(q);altered["schema"]="BOUNDED_ANCESTOR_KERNEL_QUERY_V4"
        with self.assertRaises(ak.AncestorKernelError):
            ak.query_checked(altered)

    def test_complete_v3_chunked_query_and_template_binding(self):
        q=self.v3()
        q["import_artifacts"][0]["olean_parts"]=['C:/'+'群𝒢/"\\\n\t'*1700+'A.olean']
        template=self.compact_template()
        rendered=ak.render_target(template,q)
        chunks=ChunkEncodingTests.decode(self,rendered,q)
        self.assertGreater(len(chunks),1)
        self.assertEqual(ak.strict_json("".join(chunks)),q)
        old=(self.root()/ak.IMPLEMENTATION_PATHS[1]).read_text(encoding="utf-8")
        with self.assertRaisesRegex(ak.AncestorKernelError,"TEMPLATE_WIRE_ENCODING"):
            ak.render_target(old,q)
        for legacy in (query(),ak.query_with_chunked_encoding(query())):
            with self.assertRaisesRegex(ak.AncestorKernelError,"TEMPLATE_WIRE_ENCODING"):
                ak.render_target(template,legacy)
        self.assertEqual(ak.render_target(template,{k:q[k] for k in reversed(q)}),rendered)

    def test_true_legacy_v1_and_executed_v2_target_bytes_unchanged(self):
        root=self.root()
        cases=[
            ("work/session/R11-20261117/main/ancestor_inputs/replay01.query.json",
             "52d21dfa7065aed6086bb6a776be5b4666b626f45af52a59343ac8d2cdaaf6c5",
             "work/session/R11-20261117/ancestor_kernel/replay01.lean",
             "1eb340c94f58e9c81a4bc87c1b10d3f9ad89c50434f2b6fca5926256ea1b4ef1"),
            ("work/session/R11-20261117/main/p02_ancestor/power_consumer01/discover01.query.json",
             "19b066511447b47134bd870bf39dc5f13f5a0f20096b5db434a2a4f2afca421a",
             "work/session/R11-20261117/main/p02_ancestor/power_consumer01/discover01.lean",
             "e0ef9a2dc7fff4714d08b78e6cf524b0fee9434632f7d1a7a692f0385b683e9c")]
        template=(root/ak.IMPLEMENTATION_PATHS[1]).read_text(encoding="utf-8")
        for qp,qhash,tp,thash in cases:
            with self.subTest(target=tp):
                qr=(root/qp).read_bytes();target=(root/tp).read_bytes()
                self.assertEqual(ak.hashlib.sha256(qr).hexdigest(),qhash)
                self.assertEqual(ak.hashlib.sha256(target).hexdigest(),thash)
                self.assertEqual(ak.render_target(template,ak.strict_json(qr)).encode("utf-8"),target)

    def test_lean_nontransport_code_and_original_declaration_fields_exact(self):
        old=(self.root()/ak.IMPLEMENTATION_PATHS[1]).read_text(encoding="utf-8")
        new=self.compact_template()
        self.assertEqual(ak.hashlib.sha256((self.root()/ak.IMPLEMENTATION_PATHS[1]).read_bytes()).hexdigest(),
                         "2684c2eb6113af4b6fcf1fbfb862d2278dd80e87266b33ef295bcebb766ee878")
        begin=new.index("def declarationFields")
        end=new.index("structure Limits where",begin)
        import re
        self.assertEqual(tuple(re.findall(r'"([^"]+)"',new[begin:end])),self.FIELDS)
        restored=new[:begin]+new[end:]
        restored=restored.replace('def wirePrefix := "FPG_ANCESTOR_COMPACT_V1 "',
                                   'def wirePrefix := "FPG_ANCESTOR_V1 "',1)
        start=restored.index("  let payload : Json")
        stop=restored.index("\n  let bytes := line.utf8ByteSize + 1",start)
        old_line='  let line := wirePrefix ++ (Json.mkObj (("record", toJson recordKind) :: fields)).compress'
        restored=restored[:start]+old_line+restored[stop:]
        # The approved noinline lifetime boundary is the only new nontransport change.
        # Match every complete fragment exactly, including all new refusal branches,
        # before inversely joining it; never delete an arbitrary line or code range.
        lifetime_inverse = [
            ('structure PreparedReplay where\n  closure : Closure\n  names : Array Name\n  index : NameMap Nat\n  moduleNames : Array Name\n  moduleIndex : NameMap Nat\n  cmap : Std.HashMap Name ConstantInfo\n  moduleRawImports : Array (Name × Array Import)\n  regionDescriptors : Array CompactedRegion\n\n', ''),
            ('@[noinline]\ndef prepareReplay (input : Input) (subject : String) (used : IO.Ref Nat) :\n    IO PreparedReplay := do\n', 'def process (input : Input) (subject : String) (used : IO.Ref Nat) : IO Unit := do\n'),
            ('  let mut moduleRawImports : Array (Name × Array Import) := #[]\n  for h : i in [:moduleNames.size] do\n    let m := moduleNames[i]\n    let some mi := env.getModuleIdx? m | fail "MODULE_ORIGIN"\n    let some moduleData := env.header.moduleData[mi.toNat]? | fail "MODULE_ORIGIN"\n    moduleRawImports := moduleRawImports.push (m, moduleData.imports)\n  return PreparedReplay.mk closure names index moduleNames moduleIndex cmap moduleRawImports env.header.regions\n\ndef process (input : Input) (subject : String) (used : IO.Ref Nat) : IO Unit := do\n  let prepared ← prepareReplay input subject used\n  let out := emit used input\n  let closure := prepared.closure\n  let names := prepared.names\n  let index := prepared.index\n  let moduleNames := prepared.moduleNames\n  let moduleIndex := prepared.moduleIndex\n  let cmap := prepared.cmap\n', ''),
            ('  for region in prepared.regionDescriptors do\n', '  for region in env.header.regions do\n'),
            ('  if prepared.moduleRawImports.size != moduleNames.size then fail "MODULE_ORIGIN"\n  for h : i in [:moduleNames.size] do\n    let m := moduleNames[i]\n    let some rawEntry := prepared.moduleRawImports[i]? | fail "MODULE_ORIGIN"\n    if rawEntry.1 != m then fail "MODULE_ORIGIN"\n', '  for h : i in [:moduleNames.size] do\n    let m := moduleNames[i]\n    let some mi := env.getModuleIdx? m | fail "MODULE_ORIGIN"\n'),
            ('    let imports := rawEntry.2.map fun dep => Json.mkObj [\n', '    let imports := env.header.moduleData[mi.toNat]!.imports.map fun dep => Json.mkObj [\n'),
        ]
        for approved_fragment, original_fragment in lifetime_inverse:
            self.assertEqual(restored.count(approved_fragment),1)
            restored=restored.replace(approved_fragment,original_fragment,1)
        self.assertNotIn('stderrAsMessages',new)
        self.assertNotIn('R11_PHASE_PROBE',new)
        self.assertNotIn('FPG_ANCESTOR_PHASE_PROBE',new)
        self.assertEqual(restored,old)
        self.assertIn('if fields.length != declarationFields.size then fail "DECLARATION_FIELD_ARITY"',new)
        self.assertIn('if actual.1 != expected then fail "DECLARATION_FIELD_ORDER"',new)

    def test_real_power_all_8130_records_semantically_identical_offline(self):
        root=self.root()
        qr=(root/"work/session/R11-20261117/main/p02_ancestor/power_consumer01/discover01.query.json").read_bytes()
        raw=(root/".coord/build_exit/B-20261118T002406Z-f2a77df3.stdout").read_bytes()
        self.assertEqual(ak.hashlib.sha256(qr).hexdigest(),
                         "19b066511447b47134bd870bf39dc5f13f5a0f20096b5db434a2a4f2afca421a")
        self.assertEqual(ak.hashlib.sha256(raw).hexdigest(),
                         "d14a16c9b35f05ec041839287cbe5575b362758b7e73ac2a22b9238a126f7a43")
        oldq=ak.strict_json(qr);q=self.v3(oldq)
        original=ak.parse_output(raw,query=oldq,require_replay=False)
        records=[ak.strict_json(line[len(ak.PREFIX):]) for line in raw.decode("utf-8").splitlines()]
        converted=self.encode_records(records,q)
        parsed=ak.parse_output(converted,query=q,require_replay=False)
        self.assertEqual(parsed,original)
        self.assertEqual(parsed["counts"],dict(declarations=8130,modules=337,edges=153072,expression_nodes=1155825))
        self.assertEqual(parsed["closure_sha256"],"a02096a849aeadf2cbc079edbd06ad8e2049fb100e0a9db1961be1f2dbb31486")
        self.assertLess(len(converted),len(raw))
        self.assertFalse(parsed["fresh_kernel_replay"])
        self.assertFalse(parsed["complete_required_ancestor_acceptance"])

    def test_all_values_and_typed_numeric_name_components_survive(self):
        oldq,mods,rows=fixture(ak.query_with_chunked_encoding(query()))
        rows[1]["name"]="A._private.7.群"
        rows[1]["name_components"]=["A","_private",7,"群"]
        old=ak.parse_output(wire(oldq,mods,rows),query=oldq,require_replay=False)
        q=self.v3(oldq)
        physical=self.encoded(q,mods,rows)
        decoded=[ak.strict_json(line[len(ak.COMPACT_PREFIX):]) for line in physical.decode().splitlines()]
        original=self.records(q,mods,rows)
        for a,b in zip(decoded,original):
            restored=ak._decode_compact_declaration(a) if a["record"]=="declaration" else a
            self.assertEqual(restored,b)
        self.assertEqual(ak.parse_output(physical,query=q,require_replay=False),old)

    def test_prefix_mixed_transport_and_header_subject_refused(self):
        q,mods,rows=fixture(self.v3())
        raw=self.encoded(q,mods,rows)
        for altered in (raw.replace(ak.COMPACT_PREFIX.encode(),ak.PREFIX.encode(),1),
                        raw.replace(ak.COMPACT_PREFIX.encode(),ak.PREFIX.encode()),
                        raw.replace(b"FPG_ANCESTOR_COMPACT_V1 ",b"FPG_ANCESTOR_COMPACT_V2 ")):
            with self.assertRaisesRegex(ak.AncestorKernelError,"NON_WIRE_OUTPUT"):
                ak.parse_output(altered,query=q,require_replay=False)
        oldq=ak.query_with_chunked_encoding(query())
        with self.assertRaisesRegex(ak.AncestorKernelError,"NON_WIRE_OUTPUT"):
            ak.parse_output(raw,query=oldq,require_replay=False)
        altered=raw.replace(ak.digest(q).encode(),ak.digest(oldq).encode(),1)
        with self.assertRaisesRegex(ak.AncestorKernelError,"HEADER_QUERY_BINDING"):
            ak.parse_output(altered,query=q,require_replay=False)

    def test_compact_envelope_arity_unknown_and_duplicate_fields_refused(self):
        q,mods,rows=fixture(self.v3())
        lines=self.encoded(q,mods,rows).decode().splitlines()
        at=next(i for i,line in enumerate(lines) if json.loads(line[len(ak.COMPACT_PREFIX):])["record"]=="declaration")
        row=json.loads(lines[at][len(ak.COMPACT_PREFIX):])
        bads=[{**row,"unexpected":0},{"record":"declaration","values":None},
              {"record":"declaration","values":{}},
              {"record":"declaration","values":row["values"][:-1]},
              {"record":"declaration","values":row["values"]+[None]},
              self.records(q,mods,rows)[at]]
        for bad in bads:
            with self.subTest(record=bad):
                altered=list(lines);altered[at]=ak.COMPACT_PREFIX+json.dumps(bad)
                with self.assertRaisesRegex(ak.AncestorKernelError,"COMPACT_DECLARATION"):
                    ak.parse_output("\n".join(altered)+"\n",query=q,require_replay=False)
        altered=list(lines);altered[at]=ak.COMPACT_PREFIX+'{"record":"declaration","values":[],"values":[]}'
        with self.assertRaisesRegex(ak.AncestorKernelError,"DUPLICATE_JSON_KEY"):
            ak.parse_output("\n".join(altered)+"\n",query=q,require_replay=False)

    def test_original_value_type_and_boolean_guards_remain_strict(self):
        q,mods,rows=fixture(self.v3())
        for field,value,reason in [
            ("id",True,"DECLARATION_IDENTITY"),("module",True,"DECLARATION_MODULE_KIND"),
            ("name_components",[False],"NAME_COMPONENT"),("type",True,"EDGE:type"),
            ("body",["0"],"EDGE:body"),("has_body",1,"BODY_PRESENCE"),
            ("scan_nodes",True,"SCAN_NODES"),("type_checked",0,"KERNEL_CHECK_STATUS"),
            ("body_checked",0,"KERNEL_CHECK_STATUS"),("structural_checked",0,"KERNEL_CHECK_STATUS")]:
            with self.subTest(field=field):
                raw=self.encoded(q,mods,rows).decode().splitlines()
                at=next(i for i,line in enumerate(raw) if json.loads(line[len(ak.COMPACT_PREFIX):]).get("record")=="declaration"
                        and json.loads(line[len(ak.COMPACT_PREFIX):])["values"][0]==1)
                value_row=json.loads(raw[at][len(ak.COMPACT_PREFIX):])
                value_row["values"][self.FIELDS.index(field)]=value
                raw[at]=ak.COMPACT_PREFIX+json.dumps(value_row)
                with self.assertRaisesRegex(ak.AncestorKernelError,reason):
                    ak.parse_output("\n".join(raw)+"\n",query=q,require_replay=False)

    def test_failure_missing_footer_and_exact_physical_budgets(self):
        q,mods,rows=fixture(self.v3())
        raw=self.encoded(q,mods,rows)
        with self.assertRaisesRegex(ak.AncestorKernelError,"INCOMPLETE_FOOTER"):
            ak.parse_output(b"\n".join(raw.splitlines()[:-1])+b"\n",query=q,require_replay=False)
        fail=ak.COMPACT_PREFIX+json.dumps({"record":"failure","complete":False,"error":"FPG_ANCESTOR:BATCH_BYTE_BUDGET","fresh_kernel_replay":False})+"\n"
        with self.assertRaisesRegex(ak.AncestorKernelError,"NATIVE_INCOMPLETE_OR_REJECTED"):
            ak.parse_output(raw+fail.encode(),query=q,require_replay=False)
        low=deepcopy(q);low["limits"]["max_record_bytes"]=100
        with self.assertRaisesRegex(ak.AncestorKernelError,"RECORD_BYTE_BUDGET"):
            ak.parse_output(self.encoded(low,mods,rows),query=low,require_replay=False)
        low=deepcopy(q);low["limits"]["max_record_bytes"]=1000;low["limits"]["max_batch_bytes"]=1000
        with self.assertRaisesRegex(ak.AncestorKernelError,"BATCH_BYTE_BUDGET"):
            ak.parse_output(self.encoded(low,mods,rows),query=low,require_replay=False)

    def test_original_closure_axiom_graph_and_unpaid_discovery_guards(self):
        q,mods,rows=fixture(self.v3())
        with self.assertRaisesRegex(ak.AncestorKernelError,"DISCOVERY_IS_NOT_REPLAY"):
            ak.parse_output(self.encoded(q,mods,rows),query=q)
        mutations=[
            ("missing_edge",lambda r:r[2].update(body=[8]),"EDGE:body"),
            ("body_cycle",lambda r:r[1].update(body=[2]),"CYCLIC_TYPE_OR_BODY"),
            ("missing_structural",lambda r:r[1].update(structural=[]),"MISSING_STRUCTURAL"),
            ("axiom",lambda r:r[0].update(name="sorryAx",name_components=["sorryAx"]),"NONSTANDARD_AXIOM"),
            ("unreachable",lambda r:r.append(declaration(3,"A.extra",1,"theorem",[],[],[3])),"UNRELATED_OR_UNREACHABLE")]
        for label,mutate,reason in mutations:
            with self.subTest(mutation=label):
                changed=deepcopy(rows);mutate(changed)
                with self.assertRaisesRegex(ak.AncestorKernelError,reason):
                    ak.parse_output(self.encoded(q,mods,changed),query=q,require_replay=False)
        low=deepcopy(q);low["limits"]["max_edges"]=1
        with self.assertRaisesRegex(ak.AncestorKernelError,"CLOSURE_BUDGET"):
            ak.parse_output(self.encoded(low,mods,rows),query=low,require_replay=False)

    def test_replay_original_closure_and_structural_blocks_preserved(self):
        oldq,mods,rows=fixture(ak.query_with_chunked_encoding(query()))
        rows[0]=declaration(0,"Bool",0,"inductive",[],[],[0,3])
        rows[0]["mutual"],rows[0]["constructors"]=[0],[3]
        ctor=declaration(3,"Bool.false",0,"constructor",[0],[],[0]);ctor["inductive"]=0
        rows.append(ctor)
        oldq,mods,rows=make_replay(oldq,mods,rows)
        q=self.v3(oldq)
        parsed=ak.parse_output(self.encoded(q,mods,rows),query=q)
        self.assertEqual(parsed,ak.parse_output(wire(oldq,mods,rows),query=oldq))
        self.assertTrue(parsed["fresh_kernel_replay"])
        self.assertFalse(parsed["complete_required_ancestor_acceptance"])
        rows[1]["body"]=[]
        with self.assertRaisesRegex(ak.AncestorKernelError,"CLOSURE_CHANGED"):
            ak.parse_output(self.encoded(q,mods,rows),query=q)

    def test_new_template_is_required_in_unchanged_current_vector_checks(self):
        q,mods,rows=fixture(self.v3())
        observed=ak.parse_output(self.encoded(q,mods,rows),query=q,require_replay=False)
        self.assertEqual(ak.IMPLEMENTATION_PATHS[1],"tools/coordinator/bounded_ancestor_kernel.lean")
        self.assertEqual(ak.IMPLEMENTATION_PATHS[2],"tools/coordinator/bounded_ancestor_kernel_compact.lean")
        original=snapshot(observed)
        missing=deepcopy(original);missing["implementation"].pop()
        missing["relevant_sha256"]=ak.digest(ak.snapshot_relevant_payload(missing))
        with self.assertRaisesRegex(ak.AncestorKernelError,"SNAPSHOT_REQUIRED_INPUTS"):
            ak._snapshot_checked(missing,observed)
        changed=deepcopy(original);changed["implementation"][2]["sha256"]="b"*64
        changed["relevant_sha256"]=ak.digest(ak.snapshot_relevant_payload(changed))
        with self.assertRaisesRegex(ak.AncestorKernelError,"BEFORE_AFTER_RELEVANT_INPUT_CHANGED"):
            ak.validate_input_snapshots(Path("."),observed,original,changed)
        with patch.object(ak,"capture_inputs",return_value=changed):
            with self.assertRaisesRegex(ak.AncestorKernelError,"CURRENT_RELEVANT_INPUT_CHANGED"):
                ak.validate_input_snapshots(Path("."),observed,original,original)

    def test_evidence_consumer_selects_compact_template_and_exact_target(self):
        # Providers are explicitly synthetic; only the real file/renderer/parser seam is exercised.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="ancestor-wire-") as td:
            root=Path(td)
            def put(path,raw):
                p=root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
                return ak.file_ref(root,p)
            oldq,mods,rows=make_replay(*fixture(ak.query_with_chunked_encoding(query())))
            q=self.v3(oldq)
            before=put("work/session/fixture/main/before.json",b'{"fixture":true}\n')
            q["before_snapshot_sha256"]=before["sha256"]
            put(ak.IMPLEMENTATION_PATHS[1],(self.root()/ak.IMPLEMENTATION_PATHS[1]).read_bytes())
            put(ak.IMPLEMENTATION_PATHS[2],self.compact_template().encode())
            qr=put("work/session/fixture/main/query.json",ak.canonical(q))
            target=put("work/session/fixture/main/replay.lean",ak.render_target(self.compact_template(),q).encode())
            stdout=put("work/session/fixture/main/stdout",self.encoded(q,mods,rows))
            evidence={"schema":ak.EVIDENCE_SCHEMA,"query":qr,"target":target,
                      "before":before,"after":before,"build_id":"B-fixture"}
            evidence_ref=put("work/session/fixture/main/evidence.json",ak.canonical(evidence))
            current={"artifacts_by_module":{},"root_inputs":[],"module_sources":{},
                     "toolchain_artifacts":[],"relevant_sha256":"c"*64,"packages":{}}
            native={"stdout":stdout,"metadata":{},"row":{"build_id":"B-fixture","task_id":"FIXTURE","run_id":"FIXTURE"},
                    "terminal":{"original_wait":{"fixture":True},"resource_observation":{},"controller":{}},
                    "build_pass_event":{"fixture":True},"controller_drift":[]}
            with patch.object(ak,"validate_native_build",return_value=native),patch.object(ak,"validate_input_snapshots",return_value=current):
                self.assertTrue(ak.validate_result(root,evidence_ref)["fresh_kernel_replay"])
                target=put("work/session/fixture/main/replay.lean",b"-- altered fixture target\n")
                evidence["target"]=target
                evidence_ref=put("work/session/fixture/main/evidence.json",ak.canonical(evidence))
                with self.assertRaisesRegex(ak.AncestorKernelError,"EXACT_NATIVE_RENDERER_BINDING"):
                    ak.validate_result(root,evidence_ref)


class DeclarationNameBoundaryTests(unittest.TestCase):
    def test_pi_query_all_versions_preserve_entire_semantic_vector(self):
        q=query();q["requested_roots"]=["A.π"]
        for value in (q,ak.query_with_chunked_encoding(q),
                      ak.query_with_compact_wire(ak.query_with_chunked_encoding(q))):
            self.assertEqual(ak.query_checked(value),value)
            marker='def wirePrefix := "'+ak.COMPACT_PREFIX+'"\n' if value["schema"]==ak.QUERY_SCHEMA_V3 else ""
            source=ak.render_target(marker+"__RUN_COMMAND__",value)
            self.assertIn("A.π",source)
            self.assertNotIn("\\u03c0",source)
            self.assertEqual(value["limits"],q["limits"])
            self.assertEqual(value["import_artifacts"],q["import_artifacts"])

    def test_module_and_bad_root_roles_are_not_broadened(self):
        for bad in ["A.0","A..π","A.π'","A.λ","A.π\u2028","A.π\u202e","A.π\u200b",
                    "A.π\u0301","A.π\nimport X",'A.π"', "A\\\\π","A/π","A:π","A.«π»","A.π;foo"]:
            q=query();q["requested_roots"]=[bad]
            with self.subTest(root=bad),self.assertRaises(ak.AncestorKernelError):
                ak.query_checked(q)
        for field in ("target_modules","import_artifacts"):
            q=query()
            if field=="target_modules":q[field]=["A.π"]
            else:q[field][0]["module"]="A.π"
            with self.subTest(field=field),self.assertRaises(ak.AncestorKernelError):
                ak.query_checked(q)
        for roots in ([],["A.π","A.π"],["B.z","A.π"],["A.π",3]):
            q=query();q["requested_roots"]=roots
            with self.subTest(roots=roots),self.assertRaises(ak.AncestorKernelError):
                ak.query_checked(q)

    def test_pi_wire_keeps_typed_name_and_discovery_unpaid(self):
        q,mods,rows=fixture()
        q["requested_roots"]=["A.π"]
        rows[2]["name"]="A.π";rows[2]["name_components"]=["A","π"]
        observed=ak.parse_output(wire(q,mods,rows),query=q,require_replay=False)
        self.assertEqual(observed["declarations"]["A.π"]["name_components"],["A","π"])
        self.assertFalse(observed["fresh_kernel_replay"])

    def test_implementation_change_still_refuses_current_replay_vector(self):
        q,mods,rows=fixture()
        observed=ak.parse_output(wire(q,mods,rows),query=q,require_replay=False)
        before=snapshot(observed);after=deepcopy(before)
        current=deepcopy(before)
        current["implementation"][0]["sha256"]="b"*64
        current["relevant_sha256"]=ak.digest(ak.snapshot_relevant_payload(current))
        with patch.object(ak,"capture_inputs",return_value=current):
            with self.assertRaisesRegex(ak.AncestorKernelError,"CURRENT_RELEVANT_INPUT_CHANGED"):
                ak.validate_input_snapshots(Path("."),observed,before,after)




class QueryArtifactPathTests(unittest.TestCase):
    def test_fixed_parts_preserve_queries_and_reject_parent_traversal(self):
        suffixes = ("", ".server", ".private")
        bad_bases = ["../A.olean", "/root/../A.olean", "C:/root//../A.olean",
                     "C:/群/../A.olean", "./../A.olean"]
        if sys.platform == "win32":
            bad_bases += ["C:../A.olean", "//server/share/../A.olean"]
            bad_bases += [p.replace("/", chr(92)) for p in tuple(bad_bases)]
        for count in (1, 2, 3):
            q = query()
            q["import_artifacts"][0]["olean_parts"] = [
                "C:/root/A.olean" + suffix for suffix in suffixes[:count]]
            versions = (q, ak.query_with_chunked_encoding(q),
                        ak.query_with_compact_wire(ak.query_with_chunked_encoding(q)))
            for value in versions:
                before = deepcopy(value)
                self.assertIs(ak.query_checked(value), value)
                self.assertEqual(value, before)
                for base in bad_bases:
                    with self.subTest(count=count, schema=value["schema"], base=base):
                        bad = deepcopy(value)
                        bad["import_artifacts"][0]["olean_parts"] = [
                            base + suffix for suffix in suffixes[:count]]
                        with self.assertRaisesRegex(ak.AncestorKernelError, "ARTIFACT_ALIAS"):
                            ak.query_checked(bad)

    def test_each_part_group_keeps_alias_and_order_rejections(self):
        suffixes = ("", ".server", ".private")
        for base, alias in (("C:/root/A.olean", "c:/ROOT/a.olean"),
                            ("C:/root/Straße.olean", "c:/ROOT/STRASSE.olean")):
            for count in (1, 2, 3):
                q = query()
                q["import_artifacts"][0]["olean_parts"] = [
                    base + suffix for suffix in suffixes[:count]]
                for value in (q, ak.query_with_chunked_encoding(q),
                              ak.query_with_compact_wire(ak.query_with_chunked_encoding(q))):
                    with self.subTest(base=base, count=count, schema=value["schema"]):
                        bad = deepcopy(value)
                        bad["import_artifacts"][1]["olean_parts"] = [
                            alias.replace("/", chr(92)) + suffix for suffix in suffixes[:count]]
                        with self.assertRaisesRegex(ak.AncestorKernelError, "ARTIFACT_ALIAS"):
                            ak.query_checked(bad)
                        bad = deepcopy(value)
                        bad["import_artifacts"][0]["olean_parts"] = [base, base + ".private"]
                        with self.assertRaisesRegex(ak.AncestorKernelError, "ARTIFACT_PART_ORDER"):
                            ak.query_checked(bad)

if __name__ == "__main__":
    unittest.main()
