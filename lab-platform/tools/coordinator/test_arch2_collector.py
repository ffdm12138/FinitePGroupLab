"""Inert focused component source: synthetic wire/metadata tests, no Lean or child.

The small wire fixture is explicitly synthetic. Passing these methods would test
the Python reducer/contract only; it would not establish that Lean emitted it.
An independent future Main grant is required even for these eight methods.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import arch2_collector as collector


def n(*parts):
    return [["num" if type(x) is int else "str", x] for x in parts]


def expr(text="synthetic expression"):
    return {"text": text, "expr": "synthetic pinned-repr: " + text,
            "codec": collector.EXPR_CODEC}


def checks(*, proof=False, predicate=False, body=True, data=False):
    return {"stage": "AFTER_EMPTY_KERNEL_REPLAY_CHECK_ORIGINAL_EXPRESSIONS",
            "type_checked": True, "body_checked": True if body else None,
            "type_is_proof": proof, "type_returns_prop": predicate,
            "type_is_data": True if data else None,
            "data_policy": "EXPLICIT_NAME_AND_KERNEL_STRING_TYPE" if data else None,
            "errors": []}


def fixture():
    local, zero, unpaid, ext = n("Local"), n("Zero"), n("Unimported"), n("External")
    h, statement, note, axiom = n("Local", "h"), n("Local", "assertion"), n("Local", "note"), n("propext")
    names = [h, statement, note, axiom]
    request = {"schema": collector.WIRE_SCHEMA, "mode": collector.MODE,
               "subject_sha256": "1" * 64, "local_modules": [local, zero, unpaid],
               "root_modules": [local], "ordered_targets": [local], "data_names": [note],
               "import_artifacts": [
                   {"module": x, "olean_parts": [r"C:\fixture\\" + label + ".olean"], "ir_parts": []}
                   for x, label in ((local, "local"), (zero, "zero"), (ext, "external"))]}
    records = [{"record": "BEGIN", "schema": collector.WIRE_SCHEMA, "mode": collector.MODE,
                "subject_sha256": request["subject_sha256"],
                "population_basis": "CHECKED_CONSTANTS_FULL_SMAP_FOLD",
                "all_names": names, "count": 4}]
    for index, module, members in ((0, local, [h, statement, note]), (1, zero, []), (2, ext, [axiom])):
        records.append({"record": "HEADER_MODULE", "index": index, "name": module,
            "import": {"name": module, "import_all": True, "exported": True, "meta": False},
            "has_data": True, "ir_phases": "Lean.IRPhases.all", "is_module": False,
            "imports": [], "data_names": members, "extra_names": []})
    for index, plan in enumerate(request["import_artifacts"]):
        records.append({"record": "REGION", "index": index, "path": plan["olean_parts"][0],
                        "mapped_bytes": 100, "is_memory_mapped": True,
                        "basis": "COMPACTED_REGION_RETURNED_BY_ACTUAL_READ"})
    for module, members, status in ((local, names[:3], "IMPORTED_NONEMPTY"),
            (zero, [], "IMPORTED_ZERO"), (unpaid, [], "NOT_IMPORTED_UNPAID")):
        records.append({"record": "LOCAL_MODULE", "name": module, "names": members,
                        "count": len(members), "observation": status})
    records.append({"record": "REPLAY_START", "backend": collector.BACKEND,
                    "candidate_names": names, "skipped_names": [], "safe_count": 4,
                    "empty_initial_environment": True})
    records.append({"record": "REPLAY_FINISH", "completed": True, "error": None,
                    "theorem_duplicate_rule": "PINNED_REPLAY_NAME_TYPE_LEVELS_ALL",
                    "original_body_followup": "CHECK_EACH_ORIGINAL_BODY_IN_RECONSTRUCTED_ENV"})
    for name, kind, index, module, ck in (
        (h, "theorem", 0, local, checks(proof=True)),
        (statement, "definition", 0, local, checks(predicate=True)),
        (note, "definition", 0, local, checks(data=True)),
        (axiom, "axiom", 2, ext, checks(proof=True, body=False))):
        structure = {"tag": kind, "all": [name]} if kind in collector.BODY_KINDS else {"tag": kind}
        records.append({"record": "DECLARATION", "name": name, "display": "navigation only",
            "origin": {"index": index, "module": module}, "kind": kind, "level_parameters": [],
            "type": expr("type of " + kind), "body": expr("body") if kind in collector.BODY_KINDS else None,
            "safety": {"is_unsafe": False, "is_partial": False,
                       "definition_safety": "safe" if kind == "definition" else None},
            "structure": structure, "checks": ck})
        records.append({"record": "EDGES", "name": name,
                        "type": [axiom] if kind == "theorem" else [],
                        "body": [], "structure": [name] if kind in collector.BODY_KINDS else []})
    records.append({"record": "COMPLETE", "schema": collector.WIRE_SCHEMA,
        "subject_sha256": request["subject_sha256"], "population_count": 4, "declaration_count": 4,
        "edge_count": 4, "local_count": 3, "local_module_count": 3, "header_module_count": 3,
        "region_count": 3, "origin_errors": 0, "check_errors": 0, "replay_completed": True,
        "skipped_names": [], "completed": True, "all_local_scope_rows_emitted": True,
        "unimported_local_modules": [unpaid], "full_local_population_observed": False, **collector.LIMITS})
    return request, records


def render(records):
    return "\n".join(collector.WIRE_PREFIX + json.dumps(r, ensure_ascii=False) for r in records) + "\n"


def tagged(records, tag):
    return [r for r in records if r["record"] == tag]


class CollectorContractTests(unittest.TestCase):
    def reject(self, request, records, code):
        with self.assertRaisesRegex(collector.CollectorError, code):
            collector.decode_wire(render(records), request)

    def test_C1_structural_names_unicode_anonymous_and_large_nat(self):
        huge = 10 ** 90 + 17
        vectors = [[], n("群论样例", "private.part", huge), n("x", "0"), n("x", 0)]
        ids = [collector.name_id(x) for x in vectors]
        self.assertEqual(len(set(ids)), len(ids))
        raw = collector.canonical(vectors)
        self.assertEqual(collector.exact_json(raw), vectors)
        self.assertEqual(collector.exact_json(raw)[1][-1][-1], huge)
        for bad in ([[["num", True]]], [[["num", -1]]], [[["num", 1.5]]], [[["str", 0]]]):
            with self.subTest(bad=bad), self.assertRaises(collector.CollectorError):
                collector.name_components(bad[0])
        with self.assertRaises(collector.CollectorError):
            collector.exact_json('{"same":1,"same":2}')

    def test_C2_population_zero_and_unimported_are_distinct(self):
        request, records = fixture()
        got = collector.decode_wire(render(records), request)
        self.assertEqual(len(got["declarations"]), 4)
        self.assertEqual(len(got["local_ids"]), 3)
        self.assertEqual(got["modules"][1]["observation"], "IMPORTED_ZERO")
        self.assertEqual(got["modules"][2]["observation"], "NOT_IMPORTED_UNPAID")
        self.assertFalse(got["full_local_population_observed"])
        bad = copy.deepcopy(records)
        tagged(bad, "LOCAL_MODULE")[2]["observation"] = "IMPORTED_ZERO"
        self.reject(request, bad, "IMPORTED_VS_UNIMPORTED_ZERO")
        bad = [r for r in records if not (r["record"] in {"DECLARATION", "EDGES"} and
                                         r["name"] == n("Local", "h"))]
        self.reject(request, bad, "WHOLE_POPULATION_COVERAGE")
        bad = copy.deepcopy(records)
        tagged(bad, "LOCAL_MODULE")[1]["names"] = [n("Local", "h")]
        tagged(bad, "LOCAL_MODULE")[1]["count"] = 1
        self.reject(request, bad, "LOCAL_NAME_DENOMINATOR")

    def test_C3_proofs_predicates_and_explicit_data_policy(self):
        request, records = fixture()
        result = collector.decode_wire(render(records), request)
        declarations = result["declarations"]
        self.assertTrue(declarations[collector.name_id(n("Local", "h"))]["checks"]["type_is_proof"])
        self.assertTrue(declarations[collector.name_id(n("Local", "assertion"))]["checks"]["type_returns_prop"])
        self.assertTrue(declarations[collector.name_id(n("Local", "note"))]["checks"]["type_is_data"])
        bad = copy.deepcopy(records)
        tagged(bad, "DECLARATION")[0]["checks"]["type_is_proof"] = False
        self.reject(request, bad, "THEOREM_IS_PROOF")
        bad_request = copy.deepcopy(request)
        bad_request["data_names"] = []
        self.reject(bad_request, records, "DATA_NOT_COMPLEMENT")
        bad = copy.deepcopy(records)
        tagged(bad, "DECLARATION")[0]["checks"]["body_checked"] = None
        self.reject(request, bad, "ACTUAL_ORIGINAL_BODY_CHECK")

    def test_C4_recursor_rule_rhs_support_cannot_be_dropped(self):
        request, records = fixture()
        declaration = tagged(records, "DECLARATION")[0]
        h, note, axiom = declaration["name"], n("Local", "note"), n("propext")
        declaration["kind"] = "recursor"
        declaration["body"] = None
        declaration["checks"] = checks(body=False)
        declaration["structure"] = {"tag": "recursor", "all": [note], "parameters": 0,
            "indices": 0, "motives": 1, "minors": 1, "k": False,
            "rules": [{"constructor": h, "fields": 0, "rhs": expr("actual synthetic rhs"),
                       "rhs_constants": [axiom]}]}
        edge = tagged(records, "EDGES")[0]
        edge["structure"] = [note, h, axiom]
        collector.decode_wire(render(records), request)
        # The outer counters still agree; the kind-specific raw RHS exposes the omission.
        edge["structure"] = [note, h]
        self.reject(request, records, "STRUCTURAL_EDGE_COMPLETENESS")
        # Projection typeName extraction is paid by the named pinned FoldConsts
        # API source review; no Python fixture pretends to execute Lean Expr traversal.

    def test_C5_actual_regions_reject_missing_foreign_and_alias_paths(self):
        request, records = fixture()
        collector.decode_wire(render(records), request)
        bad = copy.deepcopy(records)
        tagged(bad, "REGION")[0]["path"] = r"C:\different\local.olean"
        self.reject(request, bad, "UNEXPECTED_OR_DUPLICATE_ACTUAL_REGION")
        bad = copy.deepcopy(records)
        removed = tagged(bad, "REGION")[-1]
        bad.remove(removed)
        tagged(bad, "COMPLETE")[0]["region_count"] -= 1
        self.reject(request, bad, "MISSING_ACTUAL_SELECTED_PART")
        bad_request = copy.deepcopy(request)
        bad_request["import_artifacts"][1]["olean_parts"][0] = request["import_artifacts"][0]["olean_parts"][0].upper()
        self.reject(bad_request, records, "ARTIFACT_PATH_ALIAS")
        bad = copy.deepcopy(records)
        tagged(bad, "REGION")[0]["basis"] = "EXPECTED_MAP_ECHO"
        self.reject(request, bad, "ACTUAL_REGION")

    def test_C6_skip_partition_and_truncation_keep_unknown_unqualified(self):
        request, records = fixture()
        note = n("Local", "note")
        declaration = tagged(records, "DECLARATION")[2]
        declaration["safety"] = {"is_unsafe": True, "is_partial": False, "definition_safety": "unsafe"}
        declaration["checks"] = {"stage": "NOT_CHECKED", "type_checked": None, "body_checked": None,
            "type_is_proof": None, "type_returns_prop": None, "type_is_data": None, "data_policy": None,
            "errors": ["UNSAFE_OR_PARTIAL_PINNED_REPLAY_SKIP"]}
        tagged(records, "REPLAY_START")[0]["skipped_names"] = [note]
        tagged(records, "REPLAY_START")[0]["safe_count"] = 3
        tagged(records, "COMPLETE")[0]["skipped_names"] = [note]
        got = collector.decode_wire(render(records), request)
        self.assertEqual(got["skipped_ids"], [collector.name_id(note)])
        self.assertFalse(got["ARCH2"])
        self.reject(request, records[:-1], "TRUNCATED_PROTOCOL")
        bad = copy.deepcopy(records)
        tagged(bad, "COMPLETE")[0]["skipped_names"] = []
        self.reject(request, bad, "ACTUAL_SKIP_ACCOUNTING")
        bad = records + [{"record": "ERROR", "error": "late failure", "completed": False}]
        self.reject(request, bad, "TRAILING_PROTOCOL_RECORD")

    def test_C7_input_bytes_rebinding_does_not_change_exact_expected_request(self):
        request, _ = fixture()
        # Only this low-level exact-input gate is mocked. It does not pay the
        # public producer/Main index/SQLite/admission boundary or start a process.
        context = {"static": {"source": "fixture"}, "scope": {}, "plans": [], "data_names": []}
        admission = {"build_id": "B-20261115T000000Z-00000000"}
        subject = collector._subject(context, {"path": "grant", "bytes": 1, "sha256": "0" * 64}, admission)
        fixture_root = Path(os.environ["FPG_ARCH2_COLLECTOR_TEST_ROOT"]).resolve()
        self.assertTrue(fixture_root.is_dir())
        with tempfile.TemporaryDirectory(prefix="arch2-contract-input-", dir=fixture_root) as directory:
            root = Path(directory)
            path = root / "input.json"
            path.write_bytes(collector.canonical(request) + b"\n")
            reference = collector._binding(root, path)
            with mock.patch.object(collector, "_load_current", return_value=context), \
                 mock.patch.object(collector, "_admission", return_value=admission), \
                 mock.patch.object(collector, "_request", return_value=request):
                result = collector._current_execution(root, {}, {"path": "grant", "bytes": 1,
                    "sha256": "0" * 64}, reference, finished=False)
                self.assertEqual(result[4], collector.sha({"subject": subject, "input": reference}))
                altered = copy.deepcopy(request)
                altered["data_names"] = []
                path.write_bytes(collector.canonical(altered) + b"\n")
                rebound = collector._binding(root, path)
                with self.assertRaisesRegex(collector.CollectorError, "EXACT_BOUND_INPUT_JSON"):
                    collector._current_execution(root, {}, {"path": "grant", "bytes": 1,
                        "sha256": "0" * 64}, rebound, finished=False)

    def test_C8_axiom_closure_handles_cycles_and_preserves_missing_frontier(self):
        declarations = {x: {"kind": "axiom" if x == "a" else "definition"} for x in ("a", "b", "c", "d")}
        edges = {"a": {"type": [], "body": [], "structure": []},
                 "b": {"type": ["a"], "body": ["c"], "structure": []},
                 "c": {"type": [], "body": ["b"], "structure": ["outside"]},
                 "d": {"type": [], "body": [], "structure": []}}
        got = collector.axiom_closures(declarations, edges)
        self.assertEqual(got, {"a": ["a"], "b": ["a"], "c": ["a"], "d": []})
        request, records = fixture()
        tagged(records, "EDGES")[2]["type"] = [n("actually", "missing")]
        inventory = collector.decode_wire(render(records), request)
        self.assertEqual(inventory["missing_nodes"], [collector.name_id(n("actually", "missing"))])
        self.assertFalse(inventory["ARCH2"])


if __name__ == "__main__":
    unittest.main()
