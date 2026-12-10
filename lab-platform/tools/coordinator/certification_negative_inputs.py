"""Fixed-negative output consumption with compatible producer aliases.

This consumer never owns the source generator or native planning implementation.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import artifact_header_inputs as headers
import bounded_metadata as metadata
import build_input_manifest as inputs
from negative_source_inputs import (
    CASES,
    CASE_ORDER,
    FIXTURES,
    FROZEN_SPEC,
    HASH_AFTER,
    HASH_BEFORE,
    INPUT_PROFILE,
    LOCAL_MODULE_ROW,
    LOCAL_ORIGIN,
    NAMESPACE,
    OBSERVATION_SCHEMA,
    PURPOSES,
    QUERY_SCHEMA,
    RECIPE_SCHEMA,
    RECORD_KEYS,
    REFERENCE_FIELDS,
    SCOPE,
    SELECTION_SCHEMA,
    SPEC_SCHEMA,
    STATEMENT_PREFIX,
    STATEMENT_READER,
    TASK_SCHEMA,
    _observation_summary,
    _once,
    _reader_scope,
    _recipe,
    binding,
    checked_query,
    execution_recipe,
    fixed_driver,
    guard_entries,
    guard_selection,
    need,
    plan,
    query,
    reader_scope,
    recorded_recipe,
    render_source,
    task_binding,
    verify_files,
)


def split_output(raw, query_value):
    """Preserve each real wire segment; never classify a scope/type error as success."""
    value = checked_query(query_value)
    need(type(raw) is str and len(raw.encode("utf-8")) <= 65 << 20, "RAW_OUTPUT_BUDGET")
    statements, segments, active, current = {}, {}, None, []
    expected = list(CASE_ORDER)
    for line in raw.splitlines(keepends=True):
        if line.startswith(STATEMENT_PREFIX):
            need(active is None and not segments, "STATEMENT_RECORD_ORDER")
            row = metadata.codec.strict_json(line[len(STATEMENT_PREFIX):])
            need(type(row) is dict and set(row) == {"schema", "name", "type_expr", "statement_expr"}
                 and row["schema"] == "LEAN_FIXED_NEGATIVE_STATEMENT_EXPR_V1"
                 and row["name"] in {CASES[k]["statement"] for k in ("EXTRA_PREMISE", "EXACT_ORDER")}
                 and row["name"] not in statements, "FIXED_STATEMENT_RECORD")
            statements[row["name"]] = row
            for key in ("type_expr", "statement_expr"):
                exact = metadata.codec.validate_expr(row[key], metadata.CAPS)
                need(not exact["universes"], "CLOSED_FIXED_STATEMENT")
        elif line.startswith(metadata.PREFIXES["header"]):
            need(active is None and len(segments) < len(CASE_ORDER), "EXTRA_OR_NESTED_CASE")
            case = expected[len(segments)]
            row = metadata.codec.strict_json(line[len(metadata.PREFIXES["header"]):])
            metadata._header(row, value["cases"][case])
            active, current = case, [line]
        elif active is not None:
            current.append(line)
            if line.startswith(metadata.PREFIXES["footer"]):
                segments[active] = "".join(current)
                active, current = None, []
        else:
            need(not line.startswith(("FPG_METADATA_", "FPG_NEGATIVE_", "FPG_BOUNDED_")), "UNSCOPED_WIRE")
    need(active is None and tuple(segments) == CASE_ORDER and len(statements) == 2, "COMPLETE_FIXED_CASE_BATCH")
    return statements, segments


def _forbidden_axiom(segment, fixed):
    """Retain the exact offending real target and axiom row, not a generic failure."""
    targets, declarations = [], []
    for line in segment.splitlines():
        for kind, destination in (("target", targets), ("declaration", declarations)):
            prefix = metadata.PREFIXES[kind]
            if line.startswith(prefix):
                destination.append(metadata.codec.strict_json(line[len(prefix):]))
    matching = [row for row in targets if row.get("name") == fixed["actual"]]
    axioms = [row for row in declarations if row.get("name") == fixed["axiom"]]
    need(len(matching) == 1 and type(matching[0].get("axioms")) is list
         and fixed["axiom"] in matching[0]["axioms"]
         and set(matching[0]["axioms"]) - metadata.STANDARD_AXIOMS == {fixed["axiom"]}
         and len(axioms) == 1 and axioms[0].get("declaration_kind") == "axiom",
         "EXACT_FORBIDDEN_AXIOM_OBSERVED")


def _compact_observation(observed):
    targets = {}
    for name, row in observed["targets"].items():
        targets[name] = {key: value for key, value in row.items() if key != "transitive_declarations"}
        targets[name].update(transitive_declaration_count=len(row["transitive_declarations"]),
                            transitive_declarations_sha256=metadata.codec.digest(row["transitive_declarations"]))
    return {"targets": targets, "query": observed["query"], "raw_sha256": observed["raw_sha256"],
        "raw_bytes": observed["raw_bytes"], "declaration_graph_sha256": observed["declaration_graph_sha256"],
        "declaration_count": len(observed["declarations"]), "complete_graph_location": "BOUND_STDOUT_CASE_ROWS",
        "native_execution_qualified": False, "mathematical_acceptance": False}


def inspect_output(raw, *, query_value, expected_imports):
    """Return actual parser refusals and unpaid S-L observations; no L3 decision."""
    value = checked_query(query_value)
    statements, segments = split_output(raw, value)
    cases = {}
    for case in CASE_ORDER:
        try:
            observed = metadata._parse_data_output(segments[case], query_value=value["cases"][case],
                                             expected_imports=expected_imports)
        except ValueError as exc:
            fixed = CASES[case]
            reasons = {"UNAPPROVED_AXIOM:" + fixed["axiom"],
                       "UNAPPROVED_COLLECT_AXIOMS:" + fixed["actual"]} if "axiom" in fixed else set()
            actual = str(exc).removeprefix("BOUNDED_METADATA:")
            need(actual in reasons, "WRONG_REFUSAL:" + case + ":" + str(exc))
            _forbidden_axiom(segments[case], fixed)
            cases[case] = {"status": "REJECTED_BY_SHARED_AXIOM_CONTRACT", "reason": actual,
                           "forbidden_axiom": fixed["axiom"], "complete_metadata_accepted": False,
                           "raw_sha256": hashlib.sha256(segments[case].encode()).hexdigest()}
        else:
            need("axiom" not in CASES[case], "FORBIDDEN_AXIOM_WAS_ACCEPTED:" + case)
            statement = statements[CASES[case]["statement"]]
            need(statement["type_expr"] == observed["targets"][statement["name"]]["type_expr"], "STATEMENT_TYPE_JOIN")
            # The complete statement expression and counterexample type go to a
            # separately issued semantic review; this producer never signs L3.
            cases[case] = {"status": "PENDING_INDEPENDENT_S_L", "statement": statement,
                           "observation": _compact_observation(observed), "mathematical_acceptance": False}
    return {"schema": "LEAN_FIXED_NEGATIVE_OBSERVATION_V1", "scope": SCOPE, "cases": cases,
        "raw_sha256": hashlib.sha256(raw.encode()).hexdigest(), "raw_bytes": len(raw.encode()),
        "native_execution_qualified": False, "independent_semantics_paid": False,
        "hash_mismatch_paid": False, "all_four_classes_paid": False, "mathematical_acceptance": False}
