"""Substantive, still human/agent-judged semantic dossier validation.

The machine can demand source bytes, independently reconstructed statements,
expanded Lean types, explicit deltas and a signed-off mathematical argument.
It cannot itself decide informal/formal equivalence or reviewer honesty.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from basis_inventory import BasisError, file_hash, inside_file


def need(test: bool, label: str) -> None:
    if not test:
        raise BasisError(label)


def prose(value: Any, label: str, *, minimum: int = 15) -> None:
    need(isinstance(value, str) and len(value.strip()) >= minimum, label)


def items(value: Any, label: str, *, nonempty: bool = False) -> list[Any]:
    need(isinstance(value, list), label)
    if nonempty:
        need(bool(value), label)
    return value


def validate_source_reconstruction(root: Path, source: dict[str, Any],
                                   contract: dict[str, Any], snapshot: dict[str, Any]) -> None:
    citations = items(source.get("citations"), "SEMANTIC_SOURCE_CITATIONS_REQUIRED", nonempty=True)
    for c in citations:
        need(isinstance(c, dict), "SEMANTIC_CITATION_RECORD")
        rel = c.get("path", "")
        need(isinstance(rel, str) and rel in contract["source_files"], "SEMANTIC_SOURCE_NOT_CONTRACTED")
        need(snapshot["files"].get(rel) == file_hash(root, rel), "SEMANTIC_SOURCE_STALE")
        prose(c.get("locator"), "SEMANTIC_SOURCE_LOCATOR_MISSING", minimum=3)
        quote = c.get("exact_quote")
        prose(quote, "SEMANTIC_SOURCE_EXCERPT_REQUIRED", minimum=5)
        # The quote is extracted from the very same source file, not a paraphrase.
        need(quote in inside_file(root, rel).read_text(encoding="utf-8-sig"),
             "SEMANTIC_SOURCE_QUOTE_NOT_IN_ORIGINAL")
    for field in ("quantifiers", "hypotheses"):
        values = items(source.get(field), f"SEMANTIC_SOURCE_{field.upper()}_REQUIRED")
        for value in values:
            prose(value, f"SEMANTIC_SOURCE_{field.upper()}_ITEM")
    prose(source.get("conclusion"), "SEMANTIC_SOURCE_MATH_STATEMENT_REQUIRED")
    defs = items(source.get("definitions"), "SEMANTIC_SOURCE_DEFINITIONS_REQUIRED", nonempty=True)
    for definition in defs:
        need(isinstance(definition, dict), "SEMANTIC_SOURCE_DEFINITION_RECORD")
        prose(definition.get("symbol"), "SEMANTIC_SOURCE_SYMBOL_REQUIRED", minimum=1)
        prose(definition.get("meaning"), "SEMANTIC_SOURCE_SYMBOL_MEANING_REQUIRED")


def validate_formal_interpretation(formal: dict[str, Any], contract: dict[str, Any],
                                  type_hashes: dict[str, str], environment: dict[str, Any]) -> None:
    fdecls = formal.get("declarations")
    need(isinstance(fdecls, dict) and set(fdecls) == set(contract["declarations"]),
         "SEMANTIC_FORMAL_SCOPE_INCOMPLETE")
    for name, record in fdecls.items():
        need(isinstance(record, dict), "SEMANTIC_FORMAL_DECL_RECORD")
        need(record.get("type_sha256") == type_hashes[name], "SEMANTIC_FORMAL_TYPE_MISMATCH")
        actual = environment["declarations"][name]
        need(isinstance(record.get("elaborated_type"), str) and bool(record["elaborated_type"]),
             "SEMANTIC_FORMAL_ELABORATED_TYPE_REQUIRED")
        need(hashlib.sha256(record["elaborated_type"].encode("utf-8")).hexdigest() == type_hashes[name],
             "SEMANTIC_ELABORATED_TYPE_BYTES_MISMATCH")
        need(record["elaborated_type"] == actual["elaborated_type"],
             "SEMANTIC_FORMAL_TYPE_NOT_ACTUAL_ENVIRONMENT")
        for field in ("type_expr", "type_expr_sha256", "declaration_kind", "body_status",
                      "definition", "definition_sha256", "definition_expr", "definition_expr_sha256"):
            need(record.get(field) == actual[field],
                 "SEMANTIC_FORMAL_NOT_ACTUAL_ENVIRONMENT:" + field)
        for field in ("quantifiers", "hypotheses", "typeclass_instances"):
            values = items(record.get(field), f"SEMANTIC_FORMAL_{field.upper()}_REQUIRED")
            for value in values:
                prose(value, f"SEMANTIC_FORMAL_{field.upper()}_ITEM", minimum=3)
        prose(record.get("conclusion"), "SEMANTIC_FORMAL_CONCLUSION_REQUIRED")
        exp = items(record.get("definition_expansions"), "SEMANTIC_FORMAL_DEFINITION_EXPANSION_REQUIRED",
                    nonempty=True)
        for item in exp:
            need(isinstance(item, dict), "SEMANTIC_FORMAL_DEFINITION_RECORD")
            prose(item.get("symbol"), "SEMANTIC_FORMAL_SYMBOL", minimum=1)
            symbol = item["symbol"]
            need(symbol in environment["declarations"],
                 "SEMANTIC_DEFINITION_NOT_EXTRACTED:" + symbol)
            binding = environment["declarations"][symbol]
            # A body is the actual elaborated expression, not another report
            # about what a source declaration supposedly defines. Opaque
            # values must have their extracted body; true no-body kinds are
            # explicitly represented and may not be silently called definitions.
            need(item.get("lean_definition") == binding["definition"],
                 "SEMANTIC_DEFINITION_BODY_NOT_ACTUAL_ENVIRONMENT:" + symbol)
            for field in ("declaration_kind", "body_status", "definition_sha256",
                          "definition_expr", "definition_expr_sha256"):
                need(item.get(field) == binding[field],
                     "SEMANTIC_DEFINITION_NOT_ACTUAL_ENVIRONMENT:" + field + ":" + symbol)
            prose(item.get("mathematical_meaning"), "SEMANTIC_FORMAL_DEFINITION_MEANING")


def validate_mathematical_adjudication(decision: dict[str, Any], contract: dict[str, Any]) -> None:
    track = contract["statement_track"]
    need(decision.get("statement_track") == track, "SEMANTIC_ADJUDICATION_TRACK_MISMATCH")
    prose(decision.get("reasoned_comparison"), "SEMANTIC_ARGUMENT_MISSING", minimum=90)
    prose(decision.get("accepted_scope"), "SEMANTIC_ACCEPTED_SCOPE_MISSING", minimum=20)
    relation = decision.get("relation")
    allowed = {
        "SOURCE_LITERAL": "SOURCE_EQUIVALENT",
        "INFRASTRUCTURE": "INTENDED_FOUNDATION_DEFINITION",
        "APPLICATION_DOMAIN": "APPLICATION_DOMAIN_ONLY",
        "CORRECTED": "CORRECTED_SOURCE_ONLY",
        "CONDITIONAL": "CONDITIONAL_ONLY",
    }
    need(relation == allowed[track], "SEMANTIC_RELATION_NOT_SUFFICIENT_FOR_TRACK")
    deltas = {}
    for field in ("added_hypotheses", "omitted_hypotheses", "weakened_conclusions",
                  "restricted_domains", "definition_mismatches", "open_questions"):
        deltas[field] = items(decision.get(field), "SEMANTIC_DELTA_MISSING:" + field)
        for value in deltas[field]:
            prose(value, "SEMANTIC_DELTA_UNEXPLAINED", minimum=4)
    need(not deltas["omitted_hypotheses"] and not deltas["weakened_conclusions"]
         and not deltas["definition_mismatches"] and not deltas["open_questions"],
         "SEMANTIC_UNRESOLVED_MEANING_DELTA")
    if track in ("SOURCE_LITERAL", "INFRASTRUCTURE"):
        need(not deltas["added_hypotheses"] and not deltas["restricted_domains"],
             "SEMANTIC_NOT_SOURCE_EQUIVALENT")
    if track == "APPLICATION_DOMAIN":
        need(bool(deltas["restricted_domains"]) or bool(deltas["added_hypotheses"]),
             "SEMANTIC_APPLICATION_DOMAIN_DELTA_UNDISCLOSED")
    if track == "CONDITIONAL":
        need(bool(deltas["added_hypotheses"]), "SEMANTIC_CONDITIONAL_PREMISE_MISSING")
    if track == "CORRECTED":
        prose(decision.get("original_error_and_correction"), "SEMANTIC_CORRECTION_JUSTIFICATION")
    cases = items(decision.get("adversarial_cases"), "SEMANTIC_ADVERSARIAL_CASES_REQUIRED", nonempty=True)
    for case in cases:
        need(isinstance(case, dict), "SEMANTIC_CASE_RECORD")
        prose(case.get("question"), "SEMANTIC_CASE_QUESTION", minimum=8)
        prose(case.get("mathematical_finding"), "SEMANTIC_CASE_FINDING", minimum=20)
        need(case.get("disposition") in ("NO_CONFLICT_FOUND", "OUTSIDE_DECLARED_DOMAIN"),
             "SEMANTIC_COUNTEREXAMPLE_OR_UNKNOWN")
    # A receipt with only booleans, identities and a polished paragraph fails:
    # actual contrasting statements/defs/boundary cases must be in the dossier.
    need(decision.get("all_declared_consumers_checked") is True, "SEMANTIC_CONSUMER_SCOPE_NOT_CHECKED")


def validate_semantic_dossier(
    root: Path,
    dossier: dict[str, Any],
    contract: dict[str, Any],
    snapshot: dict[str, Any],
    type_hashes: dict[str, str],
    *,
    environment: dict[str, Any],
    actor: str,
    specifier: str,
    reviewer: str,
) -> None:
    """Reject vacuous/undocumented semantic PASS, not substitute our view for math."""
    need(isinstance(dossier, dict), "SEMANTIC_DOSSIER_NOT_OBJECT")
    need(dossier.get("schema") == "TRUSTED_BASE_SEMANTIC_DOSSIER_V1",
         "SEMANTIC_DOSSIER_SCHEMA")
    need(dossier.get("asset_id") == contract["asset_id"]
         and dossier.get("snapshot_sha256") == snapshot["snapshot_sha256"],
         "SEMANTIC_DOSSIER_IDENTITY")

    source = dossier.get("independent_source_reconstruction")
    formal = dossier.get("independent_lean_interpretation")
    decision = dossier.get("mathematical_adjudication")
    need(isinstance(source, dict) and isinstance(formal, dict) and isinstance(decision, dict),
         "SEMANTIC_THREE_STAGE_RECORD_REQUIRED")

    source_id = source.get("run_id")
    formal_id = formal.get("run_id")
    decision_id = decision.get("run_id")
    need(source_id == specifier and decision_id == reviewer and isinstance(formal_id, str)
         and len({actor, specifier, formal_id, reviewer}) == 4 and all(
             isinstance(x, str) and bool(x) for x in (actor, specifier, formal_id, reviewer)),
         "SEMANTIC_INDEPENDENT_ROLES_REQUIRED")
    need(source.get("blind_to_lean_candidate") is True
         and formal.get("blind_to_source_reconstruction") is True
         and decision.get("saw_prover_transcript") is False,
         "SEMANTIC_BLIND_REVIEW_BOUNDARY")

    need(isinstance(environment, dict) and isinstance(environment.get("declarations"), dict)
         and set(contract["declarations"]) <= set(environment["declarations"]),
         "SEMANTIC_ACTUAL_ENVIRONMENT_REQUIRED")
    validate_source_reconstruction(root, source, contract, snapshot)
    validate_formal_interpretation(formal, contract, type_hashes, environment)
    validate_mathematical_adjudication(decision, contract)
    # No trusted producer/verifier currently records actual reviewer sessions
    # and host-enforced access isolation. Run IDs, blind flags, copied logs or
    # a new self-authored PASS cannot discharge that operational obligation.
    # Environment truth can validate independently; semantics remains unpaid
    # until a separately authorized controlled-review integration exists.
    raise BasisError("SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED")
