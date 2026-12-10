"""Explicit ordinary, different-author mathematical-asset evidence.

This is a read-only evidence-contract validator, not an informal proof checker.
The Main-only event interface and canonical coordinator records are operational
trust anchors. They are not cryptographic attestations or host access isolation.
Legacy controlled-blind V1 is deliberately not called as a success fallback.
"""
from __future__ import annotations
from public_evidence_io import (need, object_value, text, names, is_sha, timestamp, _unique,
                                strict_json, public_file, read_json_strict, read_rows_strict,
                                bound_bytes, bound_json, ref_key)

from contextlib import closing
from datetime import datetime
from pathlib import Path
import sqlite3
from typing import Any

import review_run_identity as review_identity
import author_exclusion_identity as author_identity
import archived_review_identity as authority
from archived_review_identity import PROFILE, ACCEPTANCE_SCHEMA
from basis_inventory import BasisError, canonical_hash, inside_file
from basis_environment import validate_environment_evidence
from basis_semantics import (validate_source_reconstruction,
                             validate_mathematical_adjudication)
import basis_inventory as generation

LEGACY_PROFILE = "TRUSTED_BASE_ACCEPTANCE_V1"
PAYLOAD_SCHEMA = "MATH_ASSET_ACCEPTANCE_RECORD_V2"
DOSSIER_SCHEMA = "MATH_ASSET_SEMANTIC_DOSSIER_V2"
VALID = "ASSET_EVIDENCE_VALID_V2"
STANDARD_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
_HASHES = ("type_sha256", "type_expr_sha256", "definition_sha256", "definition_expr_sha256")
_TRUST = "Main-controlled official records and actual review; no host-enforced access or issuer-honesty proof."



SEMANTIC_DOSSIER_PARTS_SCHEMA = "MATH_ASSET_SEMANTIC_DOSSIER_PARTS_V1"
SEMANTIC_DOSSIER_PART_SCHEMA = "MATH_ASSET_SEMANTIC_DOSSIER_PART_V1"
SEMANTIC_DOSSIER_FIELDS = frozenset({
    "schema", "profile", "asset_id", "contract_sha256", "snapshot_sha256",
    "statement_track", "accepted_scope", "identities", "review",
    "source_reconstruction", "formal_interpretation", "critical_definitions",
    "mathematical_adjudication", "consumers", "new_findings", "challenges"})


def _read_semantic_dossier(root: Path, reference: Any) -> tuple[dict, list[dict]]:
    """One lossless, hash-bound presentation; every mathematical gate stays downstream."""
    raw = bound_bytes(root, reference)
    value = object_value(strict_json(raw.decode("utf-8-sig")), "EVIDENCE_OBJECT")
    if value.get("schema") != SEMANTIC_DOSSIER_PARTS_SCHEMA:
        return value, []  # Preserve the existing plain-record route and historical budgets.
    object_value(value, "SEMANTIC_PARTS_MANIFEST_FIELDS",
                 {"schema", "canonical_sha256", "parts"})
    need(len(raw) < 30000 and not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw,
         "SEMANTIC_PARTS_MANIFEST_WIRE")
    need(is_sha(value["canonical_sha256"]), "SEMANTIC_PARTS_CANONICAL_SHA")
    parts = value["parts"]
    need(isinstance(parts, list) and 2 <= len(parts) <= 8, "SEMANTIC_PARTS_COUNT")
    merged, seen, references = {}, set(), []
    for ref in parts:
        object_value(ref, "SEMANTIC_PART_REFERENCE", {"path", "sha256"})
        path = text(ref["path"], "SEMANTIC_PART_PATH")
        need(path not in seen and Path(path).parent == Path(reference["path"]).parent,
             "SEMANTIC_PART_PATH_SCOPE_OR_DUPLICATE")
        seen.add(path)
        part_raw = bound_bytes(root, ref)
        need(len(part_raw) < 30000 and not part_raw.startswith(b"\xef\xbb\xbf")
             and b"\r" not in part_raw, "SEMANTIC_PART_WIRE")
        part = object_value(strict_json(part_raw.decode("utf-8")),
                            "SEMANTIC_PART_FIELDS", {"schema", "sections"})
        need(part["schema"] == SEMANTIC_DOSSIER_PART_SCHEMA, "SEMANTIC_PART_SCHEMA")
        sections = object_value(part["sections"], "SEMANTIC_PART_SECTIONS")
        need(bool(sections) and set(sections) <= SEMANTIC_DOSSIER_FIELDS
             and not set(sections) & set(merged), "SEMANTIC_PART_FIELD_SCOPE_OR_DUPLICATE")
        merged.update(sections)
        references.append(ref)
    need(set(merged) == SEMANTIC_DOSSIER_FIELDS, "SEMANTIC_PARTS_INCOMPLETE")
    need(merged["schema"] in {DOSSIER_SCHEMA, "MATH_ASSET_BOUNDED_SEMANTIC_DOSSIER_V1"},
         "SEMANTIC_PARTS_PAYLOAD_SCHEMA")
    need(canonical_hash(merged) == value["canonical_sha256"], "SEMANTIC_PARTS_CONTENT_CHANGED")
    return merged, references


def _semantic_dossier(root: Path, reference: Any) -> dict:
    return _read_semantic_dossier(root, reference)[0]


def _helper_subject(contract: dict) -> dict | None:
    """Contract data only; a real producer must authenticate this at current L4."""
    if "certification_subject" not in contract:
        return None
    subject = object_value(contract["certification_subject"], "HELPER_SUBJECT_FIELDS",
        {"schema", "asset_id", "fqns", "source_grade", "frozen_statement"})
    need(subject["schema"] == "LEAN_CERTIFICATION_SUBJECT_V1"
         and subject["asset_id"] == contract["asset_id"]
         and subject["source_grade"] == "TECHNICAL_HELPER", "HELPER_SUBJECT_GRADE")
    fqns = names(subject["fqns"], "HELPER_FQNS")
    need(len(fqns) == 1, "HELPER_SINGLE_FQN")
    name = fqns[0]
    statement = subject["frozen_statement"]
    need(generation.current_leaf_reference(statement), "HELPER_FROZEN_STATEMENT")
    need(contract["declarations"] == contract["asset_declarations"] == [name]
         and contract["critical_declarations"] == []
         and contract["source_files"] == [statement["path"]]
         and "bounded_inspection" in contract, "HELPER_EXACT_SINGLE_SCOPE")
    desc = generation.current_leaf_descriptor(contract)
    module = desc["declaration_origins"][name]
    need(desc["schema"] in generation.CURRENT_LEAF_PUBLISHED_DESCRIPTOR_SCHEMAS
         and contract["modules"] == [module]
         and "producer_snapshot" in desc["producer_modules"][module],
         "HELPER_MAIN_PUBLISHED_LEAF_REQUIRED")
    return subject


def _helper_parent_exports(contract: dict, environment: dict, snapshot: dict,
                           authority: dict) -> set[str]:
    """Check transient authority from the strict current-leaf L4 readers.

    This private check issues no verdict. The public L4 entry constructs these
    objects through real producer and registered-parent readers; caller-supplied
    contexts never select helper authority.
    """
    subject = _helper_subject(contract)
    need(subject is not None, "HELPER_SUBJECT_REQUIRED")
    object_value(authority, "HELPER_CURRENT_LEAF_AUTHORITY",
        {"producer_subjects", "parent_contract", "parent_acceptance", "parent_transaction_id"})
    module = contract["modules"][0]
    subjects = object_value(authority["producer_subjects"], "HELPER_REAL_MAIN_SUBJECTS")
    need(subjects.get(module) == subject, "HELPER_REAL_MAIN_SUBJECT_MISMATCH")
    actual = environment["declarations"][subject["fqns"][0]]
    need(actual["declaring_module"] == module and actual["declaration_kind"] == "theorem"
         and actual["body_status"] == "PRESENT", "HELPER_ACTUAL_DECLARATION")
    source = environment["current_local_sources"][module]
    producer = environment["lineage"]["current_local_producers"][module]
    need(producer["kind"] == "MAIN_PUBLISHED_EXPLICIT_SETUP_LEAF"
         and producer["source"] == {key: source[key] for key in ("path", "bytes", "sha256")}
         and source["path"] == module.replace(".", "/") + ".lean"
         and snapshot["files"].get(source["path"]) == source["sha256"],
         "HELPER_ACTUAL_SOURCE_BINDING")
    statement = subject["frozen_statement"]
    need(snapshot["files"].get(statement["path"]) == statement["sha256"],
         "HELPER_FROZEN_STATEMENT_STALE")
    parent = object_value(authority["parent_contract"], "HELPER_REGISTERED_PARENT")
    acceptance = object_value(authority["parent_acceptance"], "HELPER_PARENT_ACCEPTANCE")
    requirement = {"asset_id": parent["asset_id"], "profile": parent["assurance_profile"],
        "contract_sha256": canonical_hash(parent), "accepted_scope": parent["accepted_scope"]}
    need(parent["asset_id"] != contract["asset_id"] and parent["assurance_profile"] == PROFILE
         and contract["dependency_asset_ids"] == [parent["asset_id"]]
         and contract["dependency_requirements"] == [requirement]
         and acceptance["asset_id"] == parent["asset_id"]
         and acceptance["profile"] == PROFILE
         and acceptance["contract_sha256"] == requirement["contract_sha256"]
         and acceptance["accepted_scope"] == parent["accepted_scope"]
         and is_sha(acceptance["snapshot_sha256"])
         and type(acceptance["main_event_id"]) is int and acceptance["main_event_id"] > 0
         and text(authority["parent_transaction_id"], "HELPER_PARENT_TRANSACTION", 4).startswith("TX-"),
         "HELPER_REGISTERED_PARENT_SCOPE")
    allowed = set(names(parent["declarations"], "HELPER_PARENT_EXPORTS"))
    allowed.update(names(parent["critical_declarations"], "HELPER_PARENT_CRITICAL", empty=True))
    need(subject["fqns"][0] not in allowed, "HELPER_PARENT_SELF_REFERENCE")
    return allowed


def validate_profile_contract(contract: dict[str, Any]) -> None:
    """Extra obligations are inside the whole canonical contract digest."""
    profile = contract.get("assurance_profile")
    if profile is None:
        need("certification_subject" not in contract, "HELPER_CURRENT_PROFILE_REQUIRED")
        return
    need(profile == PROFILE, "PROFILE_MISMATCH:CONTRACT")
    allowed = {"asset_id", "family", "purpose", "domain", "statement_track",
               "modules", "declarations", "source_files", "consumer_theorem_ids",
               "dependency_asset_ids", "claim_status", "counterexample_questions",
               "legacy_object_id", "program_binding", "not_safe_for", "assurance_profile",
               "contract_revision", "accepted_scope", "author_actor_ids", "asset_declarations",
               "critical_declarations", "consumer_uses", "dependency_requirements", "artifact_generation",
               "bounded_inspection", "certification_subject"}
    need(set(contract) <= allowed, "PROFILE_MISMATCH:UNKNOWN_CONTRACT_FIELDS")
    helper = _helper_subject(contract)
    if "bounded_inspection" in contract:
        generation.bounded_policy(contract)
    for field in ("contract_revision", "accepted_scope"):
        text(contract.get(field), "V2_CONTRACT_REQUIRED:" + field, 3)
    for field in ("source_files", "consumer_theorem_ids", "author_actor_ids",
                  "asset_declarations", "critical_declarations"):
        if helper is not None and field == "critical_declarations":
            names(contract.get(field), "V2_CONTRACT_REQUIRED:" + field, empty=True)
        else:
            names(contract.get(field), "V2_CONTRACT_REQUIRED:" + field)
    need(all(not p.lower().endswith(".lean") for p in contract["source_files"]),
         "SEMANTIC_DEBT:NATURAL_SOURCE_REQUIRED")
    exports = set(names(contract.get("declarations"), "V2_EXPORTS"))
    assets = set(contract["asset_declarations"])
    need(assets <= exports, "V2_ASSET_DECLARATION_SCOPE")
    uses = contract.get("consumer_uses")
    need(isinstance(uses, list) and bool(uses), "CONSUMER_USE_UNPAID:CONTRACT")
    ids: list[str] = []
    for use in uses:
        object_value(use, "CONSUMER_CONTRACT", {"theorem_id", "declaration", "uses"})
        ids.append(text(use["theorem_id"], "CONSUMER_ID"))
        if helper is None:
            need(use["declaration"] in exports and use["declaration"] not in assets,
                 "CONSUMER_DECLARATION_SCOPE")
            need(set(names(use["uses"], "CONSUMER_PARENT_DECLARATIONS")) <= assets,
                 "CONSUMER_PARENT_SCOPE")
        else:
            need(len(uses) == 1 and use["declaration"] == helper["fqns"][0],
                 "HELPER_ACTUAL_SELF_CONSUMER_SCOPE")
            need(not set(names(use["uses"], "CONSUMER_PARENT_DECLARATIONS")) & assets,
                 "HELPER_CERTIFIED_PARENT_REQUIRED")
    need(len(ids) == len(set(ids)) and set(ids) == set(contract["consumer_theorem_ids"]),
         "CONSUMER_CONTRACT_SCOPE")
    requirements = contract.get("dependency_requirements")
    need(isinstance(requirements, list), "DEPENDENCY_PROFILE_CONTRACT_REQUIRED")
    need(helper is None or len(requirements) == 1, "HELPER_SINGLE_CERTIFIED_PARENT")
    dep_ids: list[str] = []
    for dep in requirements:
        object_value(dep, "DEPENDENCY_REQUIREMENT",
                     {"asset_id", "profile", "contract_sha256", "accepted_scope"})
        dep_ids.append(text(dep["asset_id"], "DEPENDENCY_ASSET_ID"))
        need(dep["profile"] in {PROFILE, LEGACY_PROFILE} and is_sha(dep["contract_sha256"]),
             "PROFILE_MISMATCH:DEPENDENCY")
        text(dep["accepted_scope"], "DEPENDENCY_ACCEPTED_SCOPE", 3)
    need(len(dep_ids) == len(set(dep_ids)) and set(dep_ids) == set(contract["dependency_asset_ids"]),
         "DEPENDENCY_REQUIREMENT_SCOPE")


def _same_scope(value: dict[str, Any], contract: dict[str, Any], snapshot: dict[str, Any]) -> None:
    need(value.get("profile") == PROFILE, "PROFILE_MISMATCH:EVIDENCE")
    need(value.get("asset_id") == contract["asset_id"]
         and value.get("contract_sha256") == canonical_hash(contract)
         and value.get("snapshot_sha256") == snapshot["snapshot_sha256"],
         "SOURCE_OR_L2_STALE:CONTRACT_OR_SNAPSHOT")
    need(value.get("statement_track") == contract["statement_track"]
         and value.get("accepted_scope") == contract["accepted_scope"],
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:SCOPE")


def _event(conn: sqlite3.Connection, event_id: Any) -> dict[str, Any]:
    need(type(event_id) is int and event_id > 0, "OFFICIAL_EVENT_ID")
    row = conn.execute("SELECT event_id,ts,event_type,task_id,run_id,agent,payload "
                       "FROM events WHERE event_id=?", (event_id,)).fetchone()
    need(row is not None, "OFFICIAL_EVENT_MISSING")
    result = dict(row)
    result["payload"] = object_value(strict_json(result["payload"]), "OFFICIAL_EVENT_PAYLOAD")
    return result


def _participant(conn: sqlite3.Connection, record: Any,
                 main_refs: list[dict[str, Any]]) -> str:
    return review_identity.participant(conn, record, main_refs)


def _review_window(conn: sqlite3.Connection, record: dict[str, Any], *,
                   current_actions: bool) -> tuple[datetime, datetime | None]:
    return review_identity.review_window(conn, record, current_actions=current_actions)


def _official_review(root: Path, acceptance: dict[str, Any], dossier: dict[str, Any],
                     main: dict[str, Any], contract: dict[str, Any],
                     snapshot: dict[str, Any],
                     read_context: dict[str, Any], *, archived_acceptance=False) -> None:
    object_value(main, "MAIN_REVIEW_FIELDS", {
        "schema", "profile", "asset_id", "contract_sha256", "snapshot_sha256",
        "statement_track", "accepted_scope", "semantic_dossier", "environment_evidence",
        "dependency_evidence", "decision", "open_obligations", "mathematical_assessment",
        "source_formal_delta", "consumer_assessment", "relationship_to_authors_and_reviewer",
        "main_actor_references", "main_task_id", "main_run_id", "reviewed_at", "reviewed_artifacts"})
    need(main.get("schema") == "MATH_ASSET_MAIN_REVIEW_V2", "MAIN_REVIEW_SCHEMA")
    _same_scope(main, contract, snapshot)
    for field in ("semantic_dossier", "environment_evidence", "dependency_evidence"):
        need(main.get(field) == acceptance[field], "MAIN_REVIEW_BINDING:" + field)
    need(main.get("decision") == "ACCEPT_EXACT_SCOPE" and main.get("open_obligations") == [],
         "SEMANTIC_DEBT:MAIN")
    for field in ("mathematical_assessment", "source_formal_delta", "consumer_assessment",
                  "relationship_to_authors_and_reviewer"):
        text(main.get(field), "MAIN_ACTUAL_REVIEW_REQUIRED:" + field, 20)
    main_refs = main.get("main_actor_references")
    need(isinstance(main_refs, list), "MAIN_ACTOR_REFERENCES")
    identities = object_value(dossier.get("identities"), "DOSSIER_IDENTITIES", {"authors", "reviewer"})
    authors = identities["authors"]
    need(isinstance(authors, list) and bool(authors), "REAL_AUTHORS_REQUIRED")
    db = inside_file(root, ".coord/state.sqlite")
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=5)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            event = _event(conn, acceptance["main_event_id"])
            expected_payload = {
                "kind": "MATH_ASSET_MAIN_REVIEW_V2", "asset_id": contract["asset_id"], "profile": PROFILE,
                "contract_sha256": canonical_hash(contract), "snapshot_sha256": snapshot["snapshot_sha256"],
                "semantic_dossier": acceptance["semantic_dossier"],
                "environment_evidence": acceptance["environment_evidence"],
                "main_review": acceptance["main_review"], "decision": "ACCEPT_EXACT_SCOPE"}
            need(event["event_type"] == "PROGRESS" and event["agent"] == "MAIN"
                 and event["task_id"] == main.get("main_task_id")
                 and event["run_id"] == main.get("main_run_id")
                 and event["payload"] == expected_payload,
                 "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:OFFICIAL_MAIN_EVENT")
            text(main.get("main_task_id"), "MAIN_TASK_REQUIRED")
            text(main.get("main_run_id"), "MAIN_RUN_REQUIRED")
            need(timestamp(event["ts"]) >= timestamp(main["reviewed_at"]),
                 "MAIN_REVIEW_EVENT_ORDER")
            reviewer_id = _participant(conn, identities["reviewer"], main_refs)
            author_scope = author_identity.author_exclusions(
                root, conn, identities, main_refs, contract)
            author_ids = author_scope.declared_ids
            review = identities["reviewer"]
            action_times = read_context["current_action_times"] + [dossier["review"]["completed_at"]]
            archived = False
            if archived_acceptance:
                archived = authority.registered_closed_review(root, conn, review, acceptance)
            try:
                lower, upper = _review_window(conn, review, current_actions=True)
            except BasisError as exc:
                if not archived or str(exc) != "CURRENT_REVIEW_RUN_AUTHORITY_UNSUPPORTED":
                    raise
            else:
                need(all(lower <= timestamp(t) and (upper is None or timestamp(t) <= upper)
                         for t in action_times), "CURRENT_REVIEW_ACTION_OUTSIDE_RUN")
            if archived:
                authority.check(root, conn, review, acceptance, event, action_times)
            historical = read_context["historical_observations"] + [
                {"identity": c["resolution"]["historical_reviewer"],
                 "recorded_no_later_than": c["resolution"]["original_at"],
                 "kind": "PAID_REVIEW_CASE_RECORDED_TIME"}
                for c in dossier["mathematical_adjudication"]["adversarial_cases"]
                if c["resolution"]["mode"] == "PAID_REVIEW_CASE"]
            for observation in historical:
                identity = observation["identity"]
                historical_actor = _participant(conn, identity, main_refs)
                if observation["kind"] == "PAID_REVIEW_CASE_RECORDED_TIME":
                    need(historical_actor not in author_scope.excluded_ids,
                         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:HISTORICAL_REVIEWER_IS_AUTHOR")
                else:
                    # Reused SOURCE reading remains attributable to the same actor.
                    need(historical_actor == reviewer_id,
                         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:HISTORICAL_ACTOR")
                historical_lower, historical_upper = _review_window(conn, identity, current_actions=False)
                recorded = timestamp(observation["recorded_no_later_than"])
                need(historical_lower <= recorded
                     and (historical_upper is None or recorded <= historical_upper),
                     "HISTORICAL_REVIEW_RECORD_OUTSIDE_RUN")
    except sqlite3.Error as exc:
        raise BasisError("OFFICIAL_REVIEW_RECORDS_UNAVAILABLE") from exc
    source_and_responses = [
        {"path": p, "sha256": acceptance["source_bindings"][p]} for p in contract["source_files"]
    ] + list(author_scope.provenance_reads) + [c["response"] for c in dossier["challenges"]] + [
        c["resolution"]["evidence"] for c in dossier["mathematical_adjudication"]["adversarial_cases"]
        if c["resolution"]["mode"] == "PAID_REVIEW_CASE"] + read_context["required_main_reads"] + _read_semantic_dossier(root, acceptance["semantic_dossier"])[1]
    required = [acceptance["semantic_dossier"], acceptance["environment_evidence"],
                acceptance["dependency_evidence"], dossier["review"]["artifact"],
                dossier["review"]["read_ledger"]] + source_and_responses
    coverage = main.get("reviewed_artifacts")
    need(isinstance(coverage, list), "MAIN_ACTUAL_READ_COVERAGE_REQUIRED")
    paid: dict[tuple[str, str], dict[str, Any]] = {}
    for item in coverage:
        object_value(item, "MAIN_READ_RECORD", {"reference", "mode", "human_scope"})
        bound_bytes(root, item["reference"])
        key = ref_key(item["reference"])
        need(key not in paid and item["mode"] in {"FULL_TEXT", "FULL_BYTES_DISCLOSED_HUMAN_SCOPE"},
             "MAIN_READ_COVERAGE_INVALID")
        text(item["human_scope"], "MAIN_READ_SCOPE", 10)
        paid[key] = item
    need(all(ref_key(r) in paid for r in required), "MAIN_ACTUAL_READ_COVERAGE_INCOMPLETE")
    need(all(paid[ref_key(ref)]["mode"] == "FULL_TEXT" for ref in
             [acceptance["semantic_dossier"], acceptance["dependency_evidence"],
              dossier["review"]["artifact"], dossier["review"]["read_ledger"]] + source_and_responses),
         "MAIN_FULL_MATHEMATICAL_REVIEW_REQUIRED")
    need(timestamp(main["reviewed_at"]) >= timestamp(dossier["review"]["completed_at"]),
         "MAIN_READ_BEFORE_REVIEW_COMPLETED")



def _legacy_read_observation(root: Path, entry: dict[str, Any], dossier: dict[str, Any],
                             contract: dict[str, Any], acceptance: dict[str, Any]) -> dict[str, Any]:
    """One explicit adapter for the already-existing paired R7 phase1 records.

    A freeze gives an upper bound, not an invented exact per-item reading time.
    This checks the recorded facts and their current reconciliation. Actual human
    reading remains an operational trust claim, subject to the Main full review.
    """
    old = object_value(entry.get("original_observation"), "REUSE_OBSERVATION",
                       {"adapter", "provenance", "manifest", "reconciliation"})
    need(old["adapter"] == "R7_PHASE1_PAIRED_READ_V1", "REUSE_LEGACY_FORMAT_UNSUPPORTED")
    need(entry["phase"] == "SOURCE" and entry["returned_complete"] is True,
         "REUSE_LEGACY_PHASE_OR_COMPLETENESS")
    provenance_raw = bound_bytes(root, old["provenance"])
    provenance = object_value(strict_json(provenance_raw.decode("utf-8-sig")), "REUSE_PROVENANCE")
    manifest = bound_json(root, old["manifest"])
    need(provenance.get("schema") == "R7_ACTUAL_PHASE1_READING_PROVENANCE_V1"
         and manifest.get("schema") == "R7_P05_PHASE1_PUBLIC_FREEZE_V1"
         and manifest.get("phase") == 1, "REUSE_LEGACY_FORMAT_UNSUPPORTED")
    reviewer = dossier["identities"]["reviewer"]
    reconciliation = bound_json(root, old["reconciliation"])
    object_value(reconciliation, "REUSE_RECONCILIATION", {
        "schema", "adapter", "profile", "asset_id", "contract_sha256", "snapshot_sha256",
        "statement_track", "accepted_scope", "reviewer", "provenance", "manifest",
        "reference", "historical_reviewer", "recorded_no_later_than", "time_semantics",
        "full_reading", "display_recovery", "scope_explanation"})
    historical = object_value(reconciliation.get("historical_reviewer"), "REUSE_HISTORICAL_PARTICIPANT")
    need(historical.get("actor_id") == reviewer["actor_id"]
         and provenance.get("actual_reviewer") == historical.get("actor_id")
         and all(manifest.get(k) == historical.get(k) for k in ("task_id", "run_id", "worker_id")),
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:REUSE_ACTOR")
    need(provenance.get("phase2_exposure") is False
         and manifest.get("author_proof_exposure") is False, "REUSE_LEGACY_PHASE_EXPOSURE")
    # The actual pair does not provide exact per-item read times. Never adapt
    # freeze_utc to original_at or silently claim a newly blind source review.
    frozen = timestamp(manifest.get("freeze_utc"))
    need(frozen <= timestamp(entry["at"]), "READ_LEDGER_REUSE_TIME_ORDER")
    source_raw = bound_bytes(root, entry["reference"])
    for key, reference, raw, expected_hash in (
            ("public_artifact_bindings", old["provenance"], provenance_raw, False),
            ("mathematical_source_bindings", entry["reference"], source_raw, True)):
        bindings = manifest.get(key)
        need(isinstance(bindings, list) and all(isinstance(b, dict) for b in bindings),
             "REUSE_MANIFEST_BINDINGS")
        matches = [b for b in bindings if b.get("path") == reference["path"]]
        need(len(matches) == 1, "REUSE_MANIFEST_REFERENCE_MISSING_OR_DUPLICATE")
        binding = matches[0]
        need(type(binding.get("bytes")) is int and binding["bytes"] == len(raw)
             and binding.get("sha256") == reference["sha256"]
             and (not expected_hash or binding.get("expected_sha256") == reference["sha256"]),
             "REUSE_MANIFEST_BINDING_MISMATCH")
    full = provenance.get("full_actual_readings")
    partial = provenance.get("bounded_partial_actual_readings")
    absent = provenance.get("not_read_in_phase1")
    recoveries = provenance.get("display_recoveries")
    need(isinstance(full, list) and all(isinstance(r, dict) for r in full)
         and isinstance(partial, list) and all(isinstance(r, dict) for r in partial)
         and isinstance(absent, list) and all(isinstance(r, str) for r in absent)
         and isinstance(recoveries, list) and all(isinstance(r, dict) for r in recoveries),
         "REUSE_ORIGINAL_COMPLETENESS_UNSUPPORTED")
    rel = entry["reference"]["path"]
    readings = [r for r in full if r.get("path") == rel]
    need(len(readings) == 1, "REUSE_ORIGINAL_FULL_READ_MISSING_OR_DUPLICATE")
    reading = object_value(readings[0], "REUSE_ORIGINAL_FULL_READ", {"path", "claim"})
    need(reading["claim"] ==
         "Actual full text displayed and read in this run; not inherited historical reading.",
         "REUSE_ORIGINAL_COMPLETENESS_UNSUPPORTED")
    need(not any(r.get("path") == rel for r in partial)
         and not any(rel in r for r in absent), "REUSE_ORIGINAL_PARTIAL_OR_NOT_READ")
    matching_recoveries = [r for r in recoveries if r.get("path") == rel]
    need(len(matching_recoveries) <= 1, "REUSE_RECOVERY_AMBIGUOUS")
    recovery = matching_recoveries[0] if matching_recoveries else None
    if recovery is not None:
        object_value(recovery, "REUSE_DISPLAY_RECOVERY", {"path", "cause", "recovery"})
        text(recovery["cause"], "REUSE_DISPLAY_RECOVERY_CAUSE", 5)
        # Only the complete recovery descriptions actually present in this
        # existing schema are recognized. Partial/unknown prose is not a pass.
        need(recovery["recovery"] in {
            "Complete separate bounded read, max_answer_chars12000.",
            "Complete separate bounded read.",
            "Actual bounded ranges 0-90 and91-EOF displayed, recovering the complete original."},
            "REUSE_DISPLAY_RECOVERY_INCOMPLETE_OR_UNSUPPORTED")
    need(reconciliation["schema"] == "MATH_ASSET_LEGACY_READ_RECONCILIATION_V2"
         and reconciliation["adapter"] == old["adapter"], "REUSE_RECONCILIATION_SCHEMA")
    # acceptance already carries the validated current snapshot hash.
    _same_scope(reconciliation, contract, acceptance)
    need(reconciliation["reviewer"] == reviewer
         and all(reconciliation[k] == old[k] for k in ("provenance", "manifest"))
         and reconciliation["reference"] == entry["reference"],
         "REUSE_RECONCILIATION_IDENTITY_OR_REFERENCE")
    need(reconciliation["recorded_no_later_than"] == manifest["freeze_utc"]
         and reconciliation["time_semantics"] == "FREEZE_UPPER_BOUND_NOT_EXACT_READ_TIME",
         "REUSE_RECONCILIATION_TIME_SEMANTICS")
    need(reconciliation["full_reading"] == reading
         and reconciliation["display_recovery"] == recovery,
         "REUSE_RECONCILIATION_COMPLETENESS")
    text(reconciliation["scope_explanation"], "REUSE_CURRENT_SCOPE_EXPLANATION", 30)
    return {"required_main_reads": [old["provenance"], old["manifest"], old["reconciliation"]],
            "historical_observation": {"identity": historical,
                "recorded_no_later_than": manifest["freeze_utc"],
                "kind": "SOURCE_READ_FREEZE_UPPER_BOUND"}}

def _current_case_read_coverage(dossier: dict, contract: dict, acceptance: dict,
                                entries: list, context: dict) -> None:
    """New case actions use the existing official reviewer/window and read ledger."""
    resolutions = [case["resolution"] for case in
        dossier["mathematical_adjudication"]["adversarial_cases"]
        if case["resolution"]["mode"] == "CURRENT_REVIEW_CASE"]
    if not resolutions:
        return
    full, formal = {}, []
    for entry in entries:
        if not entry["returned_complete"]:
            continue
        key, when = ref_key(entry["reference"]), timestamp(entry["at"])
        if entry["mode"] == "FULL_TEXT" or (
                entry["mode"] == "REUSED_SAME_BYTES" and entry["phase"] == "SOURCE"
                and entry["reference"]["path"] in contract["source_files"]):
            full[key] = min(full.get(key, when), when)
        if (entry["phase"] == "FORMAL" and entry["mode"] in
                {"FULL_TYPE", "FULL_BYTES_DISCLOSED_HUMAN_SCOPE"}
                and entry["reference"] == acceptance["environment_evidence"]):
            formal.append(when)
    main_reads = {ref_key(ref) for ref in context["required_main_reads"]}
    for resolution in resolutions:
        need(resolution["environment_evidence"] == acceptance["environment_evidence"],
             "SOURCE_OR_L2_STALE:CURRENT_CASE_ENVIRONMENT")
        when = timestamp(resolution["reviewed_at"])
        refs = [{"path": path, "sha256": sha}
                for path, sha in resolution["reviewed_source_bindings"].items()]
        need(bool(formal) and min(formal) <= when
             and all(ref_key(ref) in full and full[ref_key(ref)] <= when for ref in refs),
             "SEMANTIC_DEBT:CURRENT_CASE_READ_COVERAGE_OR_ORDER")
        context["current_action_times"].append(resolution["reviewed_at"])
        for ref in refs:
            if ref_key(ref) not in main_reads:
                context["required_main_reads"].append(ref)
                main_reads.add(ref_key(ref))


def _read_ledger(root: Path, dossier: dict[str, Any], contract: dict[str, Any],
                 acceptance: dict[str, Any]) -> dict[str, Any]:
    review = object_value(dossier.get("review"), "REVIEW_RECORD", {
        "artifact", "read_ledger", "shared_host", "blindness", "host_enforced_access",
        "proof_authorship_changed", "read_order", "prior_exposure",
        "transcript_exposure", "completed_at"})
    need(review.get("shared_host") is True
         and review.get("blindness") == "DISCLOSED_NONBLIND"
         and review.get("host_enforced_access") == "NOT_ASSERTED"
         and review.get("proof_authorship_changed") is False,
         "PROFILE_MISMATCH:DISCLOSURE_OR_AUTHORSHIP")
    names(review.get("read_order"), "REVIEW_READ_ORDER")
    names(review.get("prior_exposure"), "REVIEW_PRIOR_EXPOSURE", empty=True)
    text(review.get("transcript_exposure"), "REVIEW_TRANSCRIPT_DISCLOSURE", 5)
    completed = timestamp(review.get("completed_at"))
    artifact = bound_bytes(root, review["artifact"]).decode("utf-8-sig")
    argument = dossier["mathematical_adjudication"]["reasoned_comparison"]
    need(argument in artifact, "SEMANTIC_DEBT:UNBOUND_REVIEW_ARGUMENT")
    ledger = bound_json(root, review["read_ledger"])
    object_value(ledger, "READ_LEDGER_FIELDS", {"schema", "reviewer", "entries"})
    need(ledger.get("schema") == "MATH_ASSET_READ_LEDGER_V2"
         and ledger.get("reviewer") == dossier["identities"]["reviewer"],
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:READ_LEDGER")
    entries = ledger.get("entries")
    need(isinstance(entries, list) and bool(entries), "READ_LEDGER_EMPTY")
    paid: set[tuple[str, str, str]] = set()
    phase_order: list[str] = []
    last = None
    context: dict[str, Any] = {"required_main_reads": [], "current_action_times": [], "historical_observations": []}
    for index, entry in enumerate(entries, 1):
        object_value(entry, "READ_OBSERVATION")
        fields = {"sequence", "at", "reference", "mode", "phase", "human_scope", "returned_complete"}
        if entry.get("mode") == "REUSED_SAME_BYTES":
            fields.add("original_observation")
        need(set(entry) == fields, "READ_OBSERVATION_FIELDS")
        phase = entry["phase"]
        need(phase in {"SOURCE", "FORMAL", "DEFINITIONS", "CONSUMER", "CHALLENGE", "RESPONSE", "CLOSURE"},
             "READ_PHASE")
        if phase not in phase_order:
            phase_order.append(phase)
        need(entry.get("sequence") == index, "READ_LEDGER_ORDER")
        when = timestamp(entry.get("at"))
        need((last is None or when >= last) and when <= completed, "READ_LEDGER_TIME_ORDER")
        last = when
        context["current_action_times"].append(entry["at"])
        bound_bytes(root, entry.get("reference"))
        mode = entry.get("mode")
        need(mode in {"FULL_TEXT", "FULL_TYPE", "FULL_BYTES_DISCLOSED_HUMAN_SCOPE",
                      "REUSED_SAME_BYTES", "PARTIAL_OR_TRUNCATED"}, "READ_MODE")
        text(entry.get("human_scope"), "READ_HUMAN_SCOPE_REQUIRED", 5)
        need(type(entry.get("returned_complete")) is bool, "READ_COMPLETENESS_REQUIRED")
        if mode == "REUSED_SAME_BYTES":
            reused = _legacy_read_observation(root, entry, dossier, contract, acceptance)
            context["required_main_reads"].extend(reused["required_main_reads"])
            context["historical_observations"].append(reused["historical_observation"])
        if entry["returned_complete"] and (
                phase == "SOURCE" and mode in {"FULL_TEXT", "REUSED_SAME_BYTES"} or
                phase == "FORMAL" and mode in {"FULL_TYPE", "FULL_BYTES_DISCLOSED_HUMAN_SCOPE", "REUSED_SAME_BYTES"} or
                phase == "CHALLENGE" and mode == "FULL_TEXT"):
            paid.add((*ref_key(entry["reference"]), phase))
    need(review["read_order"] == phase_order, "READ_ORDER_NOT_ACTUAL_LEDGER")
    refs = [({"path": p, "sha256": acceptance["source_bindings"][p]}, "SOURCE")
            for p in contract["source_files"]]
    refs.append((acceptance["environment_evidence"], "FORMAL"))
    need(all((*ref_key(ref), phase) in paid for ref, phase in refs),
         "SEMANTIC_DEBT:READ_COVERAGE_INCOMPLETE")
    _current_case_read_coverage(dossier, contract, acceptance, entries, context)
    for case in dossier["mathematical_adjudication"]["adversarial_cases"]:
        resolution = case["resolution"]
        if (resolution["mode"] == "PAID_REVIEW_CASE"
                and resolution["historical_reviewer"]["actor_id"] != ledger["reviewer"]["actor_id"]):
            need((*ref_key(resolution["evidence"]), "CHALLENGE") in paid,
                 "SEMANTIC_DEBT:CURRENT_HISTORICAL_CASE_READ_INCOMPLETE")
    return context


def _formal(dossier: dict[str, Any], contract: dict[str, Any],
            environment: dict[str, Any]) -> None:
    if environment.get("schema") == "BASIS_BOUNDED_ENVIRONMENT_V1":
        return _bounded_formal(dossier, contract, environment)
    formal = object_value(dossier.get("formal_interpretation"), "FORMAL_INTERPRETATION")
    need(set(formal) == set(contract["declarations"]), "FORMAL_DECLARATION_SCOPE")
    for name, record in formal.items():
        object_value(record, "FORMAL_RECORD", set(_HASHES) | {
            "elaborated_type", "declaration_kind", "body_status", "quantifiers",
            "hypotheses", "typeclass_instances", "conclusion", "source_correspondence", "body_read_scope"})
        actual = environment["declarations"][name]
        need(record.get("elaborated_type") == actual["elaborated_type"]
             and all(record.get(k) == actual[k] for k in _HASHES)
             and record.get("declaration_kind") == actual["declaration_kind"]
             and record.get("body_status") == actual["body_status"],
             "SOURCE_OR_L2_STALE:FORMAL_BINDING")
        for field in ("quantifiers", "hypotheses", "typeclass_instances"):
            names(record.get(field), "FORMAL_INTERPRETATION:" + field, empty=True)
        for field in ("conclusion", "source_correspondence", "body_read_scope"):
            text(record.get(field), "FORMAL_MATHEMATICAL_CONTENT:" + field, 15)
    critical = object_value(dossier.get("critical_definitions"), "CRITICAL_DEFINITIONS")
    need(set(critical) == set(contract["critical_declarations"]), "CRITICAL_DEFINITION_SCOPE")
    for name, record in critical.items():
        object_value(record, "CRITICAL_DEFINITION_RECORD", set(_HASHES) | {
            "mathematical_meaning", "use_in_argument", "human_read_scope"})
        actual = environment["declarations"].get(name)
        need(isinstance(actual, dict) and all(record.get(k) == actual[k] for k in _HASHES),
             "SOURCE_OR_L2_STALE:CRITICAL_DEFINITION")
        for field in ("mathematical_meaning", "use_in_argument", "human_read_scope"):
            text(record.get(field), "CRITICAL_DEFINITION_CONTENT:" + field, 15)


def _observed_body_dependencies(record: dict[str, Any]) -> list[str]:
    types = names(record.get("type_dependencies"), "CONSUMER_USE_UNPAID:TYPE_EDGES_UNOBSERVED", empty=True)
    body = names(record.get("body_dependencies"), "CONSUMER_USE_UNPAID:BODY_EDGES_UNOBSERVED", empty=True)
    need(types == sorted(types) and body == sorted(body)
         and sorted(set(types) | set(body)) == record["dependencies"],
         "CONSUMER_USE_UNPAID:DEPENDENCY_EDGE_PARTITION")
    need(record["body_status"] == "PRESENT" or not body, "CONSUMER_USE_UNPAID:UNOBSERVED_BODY")
    return body


def _dependency_path(declarations: dict[str, Any], start: str, target: str) -> list[str]:
    todo = [(start, [start])]
    seen: set[str] = set()
    while todo:
        name, path = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        record = declarations.get(name)
        if record is None:
            continue
        for dep in _observed_body_dependencies(record):
            if dep == target:
                return path + [dep]
            if dep in declarations and dep not in seen:
                todo.append((dep, path + [dep]))
    return []


def _consumers(root: Path, dossier: dict[str, Any], contract: dict[str, Any],
               environment: dict[str, Any]) -> list[dict[str, Any]]:
    if environment.get("schema") == "BASIS_BOUNDED_ENVIRONMENT_V1":
        return _bounded_consumers(root, dossier, contract, environment)
    records = dossier.get("consumers")
    need(isinstance(records, list) and len(records) == len(contract["consumer_uses"]),
         "CONSUMER_USE_UNPAID:SCOPE")
    by_id: dict[str, Any] = {}
    for record in records:
        object_value(record, "CONSUMER_REVIEW", {
            "theorem_id", "declaration", "uses", "mathematical_application",
            "premise_discharge", "scope_boundary", "body_use_evidence"})
        key = text(record.get("theorem_id"), "CONSUMER_REVIEW_ID")
        need(key not in by_id, "CONSUMER_USE_UNPAID:DUPLICATE")
        by_id[key] = record
    theorems = read_rows_strict(root, "docs/registry/theorems.jsonl", "theorem_id")
    paths = []
    for use in contract["consumer_uses"]:
        record = by_id.get(use["theorem_id"], {})
        need(record.get("declaration") == use["declaration"]
             and record.get("uses") == use["uses"], "CONSUMER_USE_UNPAID:DECLARATIONS")
        need(theorems.get(use["theorem_id"], {}).get("lean_decl") == use["declaration"],
             "CONSUMER_USE_UNPAID:CANONICAL_THEOREM")
        actual = environment["declarations"][use["declaration"]]
        need(actual["body_status"] == "PRESENT", "CONSUMER_USE_UNPAID:NO_PROOF_BODY")
        for field in ("mathematical_application", "premise_discharge", "scope_boundary"):
            text(record.get(field), "CONSUMER_USE_UNPAID:" + field, 20)
        body_uses = record["body_use_evidence"]
        need(isinstance(body_uses, dict) and set(body_uses) == set(use["uses"]),
             "CONSUMER_USE_UNPAID:BODY_REVIEW_SCOPE")
        for parent in use["uses"]:
            witness = object_value(body_uses[parent], "CONSUMER_BODY_REVIEW", {
                "definition_sha256", "definition_expr_sha256",
                "body_excerpt", "raw_expr_excerpt", "mathematical_argument"})
            need(witness["definition_sha256"] == actual["definition_sha256"]
                 and witness["definition_expr_sha256"] == actual["definition_expr_sha256"],
                 "CONSUMER_USE_UNPAID:BODY_STALE")
            pretty = text(witness["body_excerpt"], "CONSUMER_BODY_EXCERPT", 5)
            raw = text(witness["raw_expr_excerpt"], "CONSUMER_RAW_EXPR_EXCERPT", 5)
            need(pretty in actual["definition"] and raw in actual["definition_expr"],
                 "CONSUMER_USE_UNPAID:BODY_WITNESS")
            text(witness["mathematical_argument"], "CONSUMER_BODY_MATHEMATICAL_USE", 30)
            path = _dependency_path(environment["declarations"], use["declaration"], parent)
            need(bool(path), "CONSUMER_USE_UNPAID:ACTUAL_PROOF_DEPENDENCY")
            need(set(path[1:-1]) <= set(contract["critical_declarations"]) | set(contract["declarations"]),
                 "CONSUMER_USE_UNPAID:UNREVIEWED_ALIAS_EXPANSION")
            paths.append({"consumer": use["declaration"], "parent": parent,
                          "actual_body_dependency_path": path,
                          "proof_body_binding": {k: actual[k] for k in ("definition_sha256", "definition_expr_sha256")},
                          "body_use_assurance": "ACTUAL_BOUND_BODY_EXCERPTS_REVIEWED_BY_DISTINCT_AUTHOR_AND_MAIN",
                          "machine_boundary": "Requires new validated separate body_dependencies; old type/body union has no fallback. Mathematical applicability remains actual independent/Main judgment."})
    return paths


def _conditional_premises(dossier: dict[str, Any], contract: dict[str, Any]) -> None:
    """Conditional in S is distinct from adding a condition to S."""
    decision = dossier["mathematical_adjudication"]
    origin = object_value(decision.get("premise_origin"), "V2_PREMISE_ORIGIN", {
        "mode", "retained", "added", "wider_source_context", "scope_explanation"})
    need(origin["mode"] in {"SOURCE_CONDITIONAL", "ADDED_CONDITIONS"}, "V2_PREMISE_ORIGIN_MODE")
    text(origin["scope_explanation"], "V2_PREMISE_SCOPE_EXPLANATION", 40)
    source = dossier["source_reconstruction"]
    source_hypotheses = names(source["hypotheses"], "V2_SOURCE_PREMISES", empty=True)
    citations = source["citations"]
    formal = dossier["formal_interpretation"]
    expected = {name: set(formal[name]["hypotheses"]) for name in contract["declarations"]}
    covered: dict[str, set[str]] = {name: set() for name in expected}

    def citation(index: Any) -> None:
        need(type(index) is int and 0 <= index < len(citations), "V2_PREMISE_SOURCE_CITATION")

    def formal_map(value: Any) -> None:
        value = object_value(value, "V2_PREMISE_FORMAL_MAP")
        need(bool(value) and set(value) <= set(expected), "V2_PREMISE_FORMAL_DECLARATIONS")
        for name, hypotheses in value.items():
            actual = set(names(hypotheses, "V2_PREMISE_FORMAL_HYPOTHESES"))
            need(actual <= expected[name], "V2_PREMISE_NOT_IN_ACTUAL_FORMAL_INTERPRETATION")
            covered[name].update(actual)

    retained = origin["retained"]
    need(isinstance(retained, list), "V2_RETAINED_PREMISES")
    preserved = []
    for item in retained:
        object_value(item, "V2_RETAINED_PREMISE", {"source_hypothesis", "citation_index", "formal_hypotheses"})
        preserved.append(text(item["source_hypothesis"], "V2_SOURCE_HYPOTHESIS", 3))
        citation(item["citation_index"])
        formal_map(item["formal_hypotheses"])
    need(len(preserved) == len(set(preserved)) and set(preserved) == set(source_hypotheses),
         "V2_SELECTED_SOURCE_PREMISES_NOT_PRESERVED")
    added = origin["added"]
    need(isinstance(added, list), "V2_ADDED_PREMISES")
    additions = []
    for item in added:
        object_value(item, "V2_ADDED_PREMISE", {"added_hypothesis", "formal_hypotheses", "scope_limitation"})
        hypothesis = text(item["added_hypothesis"], "V2_ADDED_HYPOTHESIS", 4)
        need(hypothesis not in source_hypotheses, "V2_SOURCE_PREMISE_FALSELY_ADDED")
        additions.append(hypothesis)
        formal_map(item["formal_hypotheses"])
        text(item["scope_limitation"], "V2_ADDED_PREMISE_SCOPE_LIMIT", 30)
    need(len(additions) == len(set(additions)) and additions == decision["added_hypotheses"],
         "V2_ADDED_PREMISE_DELTA_MISMATCH")
    if origin["mode"] == "SOURCE_CONDITIONAL":
        need(bool(preserved) and not additions, "V2_SOURCE_CONDITIONAL_FALSE_DELTA")
    else:
        need(bool(additions), "V2_ADDED_CONDITIONS_EMPTY")
    need(covered == expected, "V2_FORMAL_PREMISE_COVERAGE_INCOMPLETE")
    wider = origin["wider_source_context"]
    need(isinstance(wider, list), "V2_WIDER_CONTEXT")
    for item in wider:
        object_value(item, "V2_WIDER_CONTEXT_RECORD",
                     {"source_premise", "citation_index", "relation", "scope_explanation"})
        premise = text(item["source_premise"], "V2_WIDER_SOURCE_PREMISE", 4)
        need(premise not in source_hypotheses, "V2_SELECTED_PREMISE_HIDDEN_AS_BACKGROUND")
        citation(item["citation_index"])
        need(item["relation"] == "UNUSED_BACKGROUND_OUTSIDE_SELECTED_SOURCE_SCOPE",
             "V2_WIDER_CONTEXT_RELATION")
        text(item["scope_explanation"], "V2_WIDER_CONTEXT_EXPLANATION", 40)
    # Citation/interpretation mappings are evidence obligations, not a machine
    # proof of mathematical equivalence or the actual completeness of prose.


def _adjudication(dossier: dict[str, Any], contract: dict[str, Any]) -> None:
    decision = object_value(dossier.get("mathematical_adjudication"), "MATHEMATICAL_ADJUDICATION")
    fields = {"statement_track", "reasoned_comparison", "accepted_scope", "relation",
              "added_hypotheses", "omitted_hypotheses", "weakened_conclusions",
              "restricted_domains", "definition_mismatches", "open_questions",
              "adversarial_cases", "all_declared_consumers_checked"}
    track = contract["statement_track"]
    if track == "CORRECTED":
        fields.add("original_error_and_correction")
    if track == "CONDITIONAL":
        fields.add("premise_origin")
    need(set(decision) == fields, "MATHEMATICAL_ADJUDICATION_FIELDS")
    if track != "CONDITIONAL":
        validate_mathematical_adjudication(decision, contract)
    else:
        # V2 only: do not change V1's track or fabricate a premise to call it.
        need(decision["statement_track"] == "CONDITIONAL", "SEMANTIC_ADJUDICATION_TRACK_MISMATCH")
        text(decision["reasoned_comparison"], "SEMANTIC_ARGUMENT_MISSING", 90)
        text(decision["accepted_scope"], "SEMANTIC_ACCEPTED_SCOPE_MISSING", 20)
        need(decision["relation"] == "CONDITIONAL_ONLY", "SEMANTIC_RELATION_NOT_SUFFICIENT_FOR_TRACK")
        for field in ("added_hypotheses", "omitted_hypotheses", "weakened_conclusions",
                      "restricted_domains", "definition_mismatches", "open_questions"):
            values = names(decision[field], "SEMANTIC_DELTA_MISSING:" + field, empty=True)
            for value in values:
                text(value, "SEMANTIC_DELTA_UNEXPLAINED", 4)
        need(not any(decision[k] for k in ("omitted_hypotheses", "weakened_conclusions",
                                         "definition_mismatches", "open_questions")),
             "SEMANTIC_UNRESOLVED_MEANING_DELTA")
        need(decision["all_declared_consumers_checked"] is True, "SEMANTIC_CONSUMER_SCOPE_NOT_CHECKED")
        _conditional_premises(dossier, contract)
    need(decision["accepted_scope"] == contract["accepted_scope"], "SEMANTIC_DEBT:SCOPE")


def _historical_case(root: Path, record: Any, case: dict[str, Any], dossier: dict[str, Any],
                     contract: dict[str, Any], snapshot: dict[str, Any]) -> None:
    record = object_value(record, "PAID_REVIEW_CASE_FIELDS", {
        "mode", "evidence", "locator", "exact_excerpt", "reviewer_actor_id",
        "reviewer_task_id", "reviewer_run_id", "original_at", "original_disposition",
        "original_scope", "original_declarations", "reviewed_source_bindings",
        "current_scope_reconciliation", "historical_reviewer"})
    need(record["mode"] == "PAID_REVIEW_CASE", "PAID_REVIEW_CASE_MODE")
    prior = bound_bytes(root, record["evidence"]).decode("utf-8-sig")
    text(record["locator"], "PAID_REVIEW_CASE_LOCATOR", 3)
    need(text(record["exact_excerpt"], "PAID_REVIEW_CASE_EXCERPT", 20) in prior,
         "PAID_REVIEW_CASE_EXCERPT_NOT_ACTUAL")
    historical = object_value(record.get("historical_reviewer"), "PAID_CASE_HISTORICAL_PARTICIPANT")
    need(all(record["reviewer_" + key] == historical.get(key) for key in ("actor_id", "task_id", "run_id")),
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:PAID_CASE_REVIEWER")
    need(historical.get("actor_id") not in contract["author_actor_ids"],
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:HISTORICAL_REVIEWER_IS_AUTHOR")
    need(timestamp(record["original_at"]) <= timestamp(dossier["review"]["completed_at"]),
         "PAID_REVIEW_CASE_TIME_ORDER")
    need(record["original_disposition"] == case["disposition"], "PAID_REVIEW_CASE_DISPOSITION")
    text(record["original_scope"], "PAID_REVIEW_CASE_ORIGINAL_SCOPE", 20)
    old_decls = names(record["original_declarations"], "PAID_REVIEW_CASE_DECLARATIONS")
    need(set(case["declarations"]) <= set(old_decls), "PAID_REVIEW_CASE_SCOPE")
    versions = object_value(record["reviewed_source_bindings"], "PAID_REVIEW_CASE_SOURCE_VERSION")
    needed_modules = {m.replace(".", "/") + ".lean" for m in contract["modules"]}
    need(needed_modules <= set(versions) and bool(set(versions) & set(contract["source_files"])),
         "PAID_REVIEW_CASE_SOURCE_SCOPE")
    for path, digest in versions.items():
        need(snapshot["files"].get(path) == digest, "SOURCE_OR_L2_STALE:PAID_REVIEW_CASE")
        bound_bytes(root, {"path": path, "sha256": digest})
    text(record["current_scope_reconciliation"], "PAID_REVIEW_CASE_CURRENT_RECONCILIATION", 50)
    # Main reads the actual old actor/version/scope and cited passage. Arbitrary
    # old prose formats and claimed chronology are not host attestations.


def _current_review_case(record: Any, case: dict, dossier: dict,
                         contract: dict, snapshot: dict, artifact: str) -> None:
    """An actual current no-conflict answer; real findings keep their old closure."""
    object_value(record, "CURRENT_REVIEW_CASE_FIELDS", {
        "mode", "reviewer", "reviewed_at", "snapshot_sha256",
        "environment_evidence", "reviewed_source_bindings"})
    need(record["mode"] == "CURRENT_REVIEW_CASE"
         and record["reviewer"] == dossier["identities"]["reviewer"]
         and record["reviewer"].get("owner_role") == "CHILD_WORKER"
         and record["reviewer"].get("actor_id") not in contract["author_actor_ids"],
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:CURRENT_CASE")
    reference = object_value(record["environment_evidence"], "CURRENT_CASE_ENVIRONMENT",
                             {"path", "sha256"})
    need(is_sha(reference["sha256"]) and bool(text(reference["path"], "CURRENT_CASE_ENVIRONMENT_PATH"))
         and record["snapshot_sha256"] == snapshot["snapshot_sha256"],
         "SOURCE_OR_L2_STALE:CURRENT_CASE")
    source_paths = set(contract["source_files"]) | {
        module.replace(".", "/") + ".lean" for module in contract["modules"]}
    versions = object_value(record["reviewed_source_bindings"], "CURRENT_CASE_SOURCE_BINDINGS")
    need(set(versions) == source_paths and all(is_sha(sha) and
         snapshot["files"].get(path) == sha for path, sha in versions.items()),
         "SOURCE_OR_L2_STALE:CURRENT_CASE_SOURCES")
    need(timestamp(record["reviewed_at"]) <= timestamp(dossier["review"]["completed_at"]),
         "CURRENT_CASE_TIME_ORDER")
    need(case["question"] in artifact and case["mathematical_finding"] in artifact,
         "SEMANTIC_DEBT:CURRENT_CASE_ACTUAL_ARGUMENT")
    # _read_ledger binds the exact accepted environment and complete source/type
    # reads. _official_review checks this real participant and all action times.
    # This case cannot close or erase any entry in new_findings.


def _challenges(root: Path, dossier: dict[str, Any], contract: dict[str, Any],
                snapshot: dict[str, Any]) -> None:
    _adjudication(dossier, contract)
    questions = names(contract["counterexample_questions"], "CONTRACT_COUNTERCHALLENGE_QUESTIONS")
    cases = dossier["mathematical_adjudication"]["adversarial_cases"]
    need(isinstance(cases, list), "SEMANTIC_ADVERSARIAL_CASES_REQUIRED")
    findings = dossier.get("new_findings")
    need(isinstance(findings, list), "NEW_FINDINGS_EXPLICIT_LIST")
    by_id: dict[str, Any] = {}
    for finding in findings:
        object_value(finding, "NEW_FINDING_FIELDS", {
            "id", "question", "required_question", "declarations", "finding", "raised_at", "response_required"})
        key = text(finding["id"], "NEW_FINDING_ID")
        need(key not in by_id, "NEW_FINDING_DUPLICATE")
        text(finding["question"], "NEW_FINDING_QUESTION", 15)
        text(finding["finding"], "NEW_FINDING_ACTUAL_CONTENT", 20)
        need(set(names(finding["declarations"], "NEW_FINDING_DECLARATIONS")) <= set(contract["declarations"]),
             "NEW_FINDING_DECLARATION_SCOPE")
        need(finding["required_question"] is None or finding["required_question"] in questions,
             "NEW_FINDING_REQUIRED_CASE_UNKNOWN")
        need(finding["response_required"] is True, "NEW_ACTIONABLE_FINDING_RESPONSE_REQUIRED")
        need(timestamp(finding["raised_at"]) <= timestamp(dossier["review"]["completed_at"]),
             "NEW_FINDING_TIME_ORDER")
        by_id[key] = finding
    seen_questions: set[str] = set()
    mapped_findings: set[str] = set()
    current_artifact = None
    for case in cases:
        object_value(case, "COUNTERCHALLENGE_CASE_FIELDS",
                     {"question", "declarations", "mathematical_finding", "disposition", "resolution"})
        question = case["question"]
        need(question in questions and question not in seen_questions, "COUNTERCHALLENGE_MISSING_DUPLICATE_OR_UNRELATED")
        seen_questions.add(question)
        scope = set(names(case["declarations"], "COUNTERCHALLENGE_DECLARATIONS"))
        need(scope <= set(contract["declarations"]), "COUNTERCHALLENGE_DECLARATION_SCOPE")
        text(case["mathematical_finding"], "SEMANTIC_CASE_FINDING", 20)
        need(case["disposition"] in {"NO_CONFLICT_FOUND", "OUTSIDE_DECLARED_DOMAIN"},
             "SEMANTIC_COUNTEREXAMPLE_OR_UNKNOWN")
        resolution = object_value(case["resolution"], "COUNTERCHALLENGE_RESOLUTION")
        if resolution.get("mode") == "PAID_REVIEW_CASE":
            _historical_case(root, resolution, case, dossier, contract, snapshot)
        elif resolution.get("mode") == "CURRENT_REVIEW_CASE":
            if current_artifact is None:
                current_artifact = bound_bytes(root, dossier["review"]["artifact"]).decode("utf-8-sig")
            _current_review_case(resolution, case, dossier, contract, snapshot, current_artifact)
        else:
            object_value(resolution, "NEW_FINDING_CASE_FIELDS", {"mode", "finding_ids"})
            need(resolution["mode"] == "NEW_FINDING", "COUNTERCHALLENGE_RESOLUTION_MODE")
            for key in names(resolution["finding_ids"], "NEW_FINDING_CASE_IDS"):
                need(key in by_id and key not in mapped_findings, "NEW_FINDING_CASE_MISSING_OR_DUPLICATE")
                finding = by_id[key]
                need(finding["required_question"] == question and set(finding["declarations"]) == scope,
                     "NEW_FINDING_CASE_SCOPE_MISMATCH")
                mapped_findings.add(key)
    need(seen_questions == set(questions), "SEMANTIC_DEBT:COUNTERCHALLENGE_SCOPE")
    need(mapped_findings == {k for k, f in by_id.items() if f["required_question"] is not None},
         "NEW_FINDING_REQUIRED_COVERAGE_INCOMPLETE")
    closures = dossier.get("challenges")
    need(isinstance(closures, list), "NEW_FINDING_CLOSURES_LIST")
    closed: set[str] = set()
    for closure in closures:
        object_value(closure, "NEW_FINDING_CLOSURE_FIELDS",
                     {"finding_id", "response", "response_excerpt", "closure_argument", "status", "closed_at"})
        key = closure["finding_id"]
        need(key in by_id and key not in closed, "NEW_FINDING_CLOSURE_MISSING_DUPLICATE_OR_UNRELATED")
        finding = by_id[key]
        response = bound_json(root, closure["response"])
        object_value(response, "ACTUAL_FINDING_RESPONSE_FIELDS", {
            "schema", "profile", "asset_id", "contract_sha256", "snapshot_sha256", "statement_track", "accepted_scope",
            "kind", "finding_id", "finding_sha256", "question", "declarations",
            "response_actor_id", "responded_at", "response_text"})
        need(response["schema"] == "MATH_ASSET_FINDING_RESPONSE_V2"
             and response["kind"] == "AUTHOR_RESPONSE_TO_NEW_FINDING", "ACTUAL_FINDING_RESPONSE_KIND")
        _same_scope(response, contract, snapshot)
        need(response["finding_id"] == key and response["finding_sha256"] == canonical_hash(finding)
             and response["question"] == finding["question"] and response["declarations"] == finding["declarations"],
             "ACTUAL_FINDING_RESPONSE_SCOPE_MISMATCH")
        need(response["response_actor_id"] in contract["author_actor_ids"], "ACTUAL_FINDING_RESPONSE_AUTHOR")
        author_identity.refuse_exclusion_only_response(
            dossier["identities"]["authors"], response["response_actor_id"])
        answer = text(response["response_text"], "ACTUAL_FINDING_RESPONSE_CONTENT", 30)
        need(text(closure["response_excerpt"], "ACTUAL_RESPONSE_REQUIRED", 20) in answer,
             "ACTUAL_FINDING_RESPONSE_EXCERPT")
        text(closure["closure_argument"], "SEMANTIC_DEBT:CLOSURE_ARGUMENT", 30)
        need(closure["status"] == "RESOLVED", "SEMANTIC_DEBT:OPEN_CHALLENGE")
        need(timestamp(finding["raised_at"]) <= timestamp(response["responded_at"])
             <= timestamp(closure["closed_at"]) <= timestamp(dossier["review"]["completed_at"]),
             "SEMANTIC_DEBT:CHALLENGE_ORDER")
        closed.add(key)
    need(closed == set(by_id), "SEMANTIC_DEBT:NEW_FINDING_RESPONSE_OR_CLOSURE_MISSING")


def _dependencies(root: Path, ref: Any, acceptance: dict[str, Any],
                  contract: dict[str, Any], snapshot: dict[str, Any]) -> None:
    receipt = bound_json(root, ref)
    object_value(receipt, "DEPENDENCY_EVIDENCE_FIELDS", {
        "schema", "profile", "asset_id", "contract_sha256", "snapshot_sha256",
        "statement_track", "accepted_scope", "environment_evidence", "local_module_closure",
        "open_proof_debts", "external_scope_and_qualification", "raw_evidence"})
    need(receipt.get("schema") == "MATH_ASSET_DEPENDENCY_EVIDENCE_V2", "DEPENDENCY_EVIDENCE_SCHEMA")
    _same_scope(receipt, contract, snapshot)
    need(receipt.get("environment_evidence") == acceptance["environment_evidence"]
         and receipt.get("local_module_closure") == snapshot["local_module_closure"]
         and receipt.get("open_proof_debts") == [], "SOURCE_OR_L2_STALE:DEPENDENCIES")
    text(receipt.get("external_scope_and_qualification"), "DEPENDENCY_QUALIFICATION_REQUIRED", 40)
    refs = receipt.get("raw_evidence")
    need(isinstance(refs, list) and bool(refs), "DEPENDENCY_RAW_EVIDENCE_REQUIRED")
    for raw in refs:
        bound_bytes(root, raw)
    # Main's officially anchored review binds this exact receipt and its raw
    # inputs. This is not a lockfile-only inference or an automatic proof that
    # every external proof was honestly reviewed/replayed.


def validate_current_asset_certificate(root: Path, contract: dict[str, Any],
                                       snapshot: dict[str, Any], row: Any) -> dict[str, Any]:
    result = {"status": "NOT_REVALIDATED_V2", "profile": PROFILE,
              "accepted_scope": contract.get("accepted_scope"), "reasons": [],
              "review_assurance": "DIFFERENT_AUTHOR_DISCLOSED",
              "host_enforced_access": "NOT_ASSERTED", "assurance_limit": _TRUST}
    if row is None:
        return dict(result, reasons=["CURRENT_ASSET_V2_CERTIFICATE_MISSING"])
    try:
        need("certification_subject" not in contract, "HELPER_REQUIRES_CURRENT_LEAF_L4")
        validate_profile_contract(contract)
        need(contract.get("assurance_profile") == PROFILE, "PROFILE_MISMATCH:CONTRACT")
        object_value(row, "ACCEPTANCE_ENVELOPE", {"schema", "profile", "asset_id", "acceptance"})
        need(row["schema"] == ACCEPTANCE_SCHEMA and row["profile"] == PROFILE
             and row["asset_id"] == contract["asset_id"], "PROFILE_MISMATCH:ACCEPTANCE")
        acceptance = bound_json(root, row["acceptance"])
        object_value(acceptance, "ACCEPTANCE_RECORD_FIELDS", {
            "schema", "profile", "asset_id", "contract_sha256", "snapshot_sha256",
            "statement_track", "accepted_scope", "source_bindings", "environment_evidence",
            "semantic_dossier", "dependency_evidence", "main_review", "main_event_id"})
        need(acceptance.get("schema") == PAYLOAD_SCHEMA, "ACCEPTANCE_RECORD_SCHEMA")
        _same_scope(acceptance, contract, snapshot)
        need(not snapshot["lexical_risks"], "SOURCE_OR_L2_STALE:LEXICAL_TRUST_FLAGS")
        expected_sources = {p: snapshot["files"][p] for p in contract["source_files"]}
        need(acceptance.get("source_bindings") == expected_sources, "SOURCE_OR_L2_STALE:SOURCES")
        for p, digest in expected_sources.items():
            bound_bytes(root, {"path": p, "sha256": digest})
        # Existing public validator binds actual Main job/event, raw machine
        # types/Expr/bodies, commands, replay, toolchain and current snapshot.
        environment = validate_environment_evidence(root, contract, snapshot,
                                                     acceptance["environment_evidence"])
        required = set(contract["declarations"]) | set(contract["critical_declarations"])
        need(required <= set(environment["declarations"]), "SOURCE_OR_L2_STALE:DECLARATIONS")
        need(all(set(environment["axioms_by_declaration"][n]) <= STANDARD_AXIOMS for n in required),
             "NONSTANDARD_AXIOM")
        dossier = _semantic_dossier(root, acceptance["semantic_dossier"])
        object_value(dossier, "DOSSIER_FIELDS", {
            "schema", "profile", "asset_id", "contract_sha256", "snapshot_sha256",
            "statement_track", "accepted_scope", "identities", "review", "source_reconstruction",
            "formal_interpretation", "critical_definitions", "mathematical_adjudication",
            "consumers", "new_findings", "challenges"})
        expected_dossier = (BOUNDED_DOSSIER_SCHEMA if "bounded_inspection" in contract else DOSSIER_SCHEMA)
        need(dossier.get("schema") == expected_dossier, "SEMANTIC_DOSSIER_SCHEMA_V2")
        _same_scope(dossier, contract, snapshot)
        source = object_value(dossier.get("source_reconstruction"), "SOURCE_RECONSTRUCTION",
                              {"citations", "quantifiers", "hypotheses", "conclusion", "definitions"})
        validate_source_reconstruction(root, source, contract, snapshot)
        need({r["path"] for r in source["citations"]} == set(contract["source_files"]),
             "SEMANTIC_DEBT:SOURCE_COVERAGE")
        _formal(dossier, contract, environment)
        _challenges(root, dossier, contract, snapshot)
        read_context = _read_ledger(root, dossier, contract, acceptance)
        paths = _consumers(root, dossier, contract, environment)
        _dependencies(root, acceptance["dependency_evidence"], acceptance, contract, snapshot)
        _bounded_ancestor_acceptance_gate(contract, environment)
        main = bound_json(root, acceptance["main_review"])
        _official_review(root, acceptance, dossier, main, contract, snapshot, read_context)
        return dict(result, status=VALID, reasons=[], contract_sha256=canonical_hash(contract),
                    snapshot_sha256=snapshot["snapshot_sha256"],
                    scope_sha256=canonical_hash(contract["accepted_scope"]),
                    environment_evidence=acceptance["environment_evidence"],
                    semantic_dossier=acceptance["semantic_dossier"],
                    main_event_id=acceptance["main_event_id"],
                    actual_consumer_dependencies=paths,
                    consumer_use_assurance="VALIDATED_BODY_DEPENDENCIES_PLUS_DISTINCT_AUTHOR_AND_MAIN_MATHEMATICAL_JUDGMENT",
                    shared_host=True,
                    blindness="DISCLOSED_NONBLIND")
    except (BasisError, OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
        return dict(result, status="INVALID_OR_STALE_V2", reasons=[str(exc)])


BOUNDED_DOSSIER_SCHEMA = "MATH_ASSET_BOUNDED_SEMANTIC_DOSSIER_V1"
_BOUNDED_BINDING_FIELDS = {"type_sha256", "type_expr_sha256", "declaration_binding_sha256",
                           "definition_expr_sha256", "body_artifact_identity_sha256"}


def _bounded_actual_binding(actual: dict) -> dict:
    """No legacy definition/definition_expr string hashes are synthesized."""
    identity = actual.get("body_artifact_identity")
    if actual["body_status"] == "PRESENT":
        need(isinstance(identity, dict) and identity.get("proof_expression_hash") is False
             and identity.get("fresh_kernel_replay") is False
             and identity.get("subject", {}).get("fqn") == actual["name"],
             "BOUNDED_BODY_IDENTITY")
        body = identity["sha256"]
    else:
        need(identity is None, "BOUNDED_UNEXPECTED_BODY_IDENTITY")
        body = None
    return {**{k: actual[k] for k in
               ("type_sha256", "type_expr_sha256", "declaration_binding_sha256", "definition_expr_sha256")},
            "body_artifact_identity_sha256": body}


def _bounded_formal(dossier: dict, contract: dict, environment: dict) -> None:
    need("bounded_inspection" in contract and dossier.get("schema") == BOUNDED_DOSSIER_SCHEMA,
         "BOUNDED_FORMAL_SCHEMA")
    formal = object_value(dossier.get("formal_interpretation"), "BOUNDED_FORMAL")
    need(set(formal) == set(contract["declarations"]), "FORMAL_DECLARATION_SCOPE")
    for name, record in formal.items():
        object_value(record, "BOUNDED_FORMAL_RECORD", _BOUNDED_BINDING_FIELDS | {
            "schema", "elaborated_type", "declaration_kind", "body_status", "quantifiers",
            "hypotheses", "typeclass_instances", "conclusion", "source_correspondence", "body_read_scope"})
        actual = environment["declarations"][name]
        binding = _bounded_actual_binding(actual)
        need(record["schema"] == "MATH_ASSET_BOUNDED_FORMAL_BINDING_V1"
             and all(record[k] == v for k, v in binding.items())
             and all(record[k] == actual[k] for k in ("elaborated_type", "declaration_kind", "body_status")),
             "SOURCE_OR_L2_STALE:BOUNDED_FORMAL_BINDING")
        for field in ("quantifiers", "hypotheses", "typeclass_instances"):
            names(record.get(field), "FORMAL_INTERPRETATION:" + field, empty=True)
        for field in ("conclusion", "source_correspondence", "body_read_scope"):
            text(record.get(field), "FORMAL_MATHEMATICAL_CONTENT:" + field, 15)
    critical = object_value(dossier.get("critical_definitions"), "CRITICAL_DEFINITIONS")
    need(set(critical) == set(contract["critical_declarations"]), "CRITICAL_DEFINITION_SCOPE")
    for name, record in critical.items():
        object_value(record, "BOUNDED_CRITICAL_RECORD", _BOUNDED_BINDING_FIELDS | {
            "schema", "mathematical_meaning", "use_in_argument", "human_read_scope"})
        actual = environment["declarations"][name]
        binding = _bounded_actual_binding(actual)
        need(record["schema"] == "MATH_ASSET_BOUNDED_FORMAL_BINDING_V1"
             and all(record[k] == v for k, v in binding.items()),
             "SOURCE_OR_L2_STALE:BOUNDED_CRITICAL_BINDING")
        if actual["declaration_kind"] == "definition":
            need(isinstance(actual.get("definition_expr"), dict)
                 and is_sha(actual.get("definition_expr_sha256")), "BOUNDED_CRITICAL_DEFINITION_UNOBSERVED")
        for field in ("mathematical_meaning", "use_in_argument", "human_read_scope"):
            text(record.get(field), "CRITICAL_DEFINITION_CONTENT:" + field, 15)


def _bounded_consumers(root: Path, dossier: dict, contract: dict, environment: dict,
                       *, helper_authority=None, snapshot=None) -> list[dict]:
    helper = _helper_subject(contract)
    parent_exports = (None if helper is None else
        _helper_parent_exports(contract, environment, snapshot, helper_authority))
    need("bounded_inspection" in contract and dossier.get("schema") == BOUNDED_DOSSIER_SCHEMA,
         "BOUNDED_CONSUMER_SCHEMA")
    records = dossier.get("consumers")
    need(isinstance(records, list) and len(records) == len(contract["consumer_uses"]),
         "CONSUMER_USE_UNPAID:SCOPE")
    by_id = {}
    for record in records:
        object_value(record, "CONSUMER_REVIEW", {
            "theorem_id", "declaration", "uses", "mathematical_application",
            "premise_discharge", "scope_boundary", "body_use_evidence"})
        key = text(record.get("theorem_id"), "CONSUMER_REVIEW_ID")
        need(key not in by_id, "CONSUMER_USE_UNPAID:DUPLICATE")
        by_id[key] = record
    theorems = read_rows_strict(root, "docs/registry/theorems.jsonl", "theorem_id")
    paths = []
    for use in contract["consumer_uses"]:
        if parent_exports is not None:
            need(use["declaration"] == helper["fqns"][0]
                 and set(use["uses"]) <= parent_exports, "HELPER_UNREVIEWED_PARENT_DECLARATION")
        record = by_id.get(use["theorem_id"], {})
        need(record.get("declaration") == use["declaration"] and record.get("uses") == use["uses"],
             "CONSUMER_USE_UNPAID:DECLARATIONS")
        need(theorems.get(use["theorem_id"], {}).get("lean_decl") == use["declaration"],
             "CONSUMER_USE_UNPAID:CANONICAL_THEOREM")
        actual = environment["declarations"][use["declaration"]]
        need(actual["body_status"] == "PRESENT", "CONSUMER_USE_UNPAID:NO_PROOF_BODY")
        binding = _bounded_actual_binding(actual)
        for field in ("mathematical_application", "premise_discharge", "scope_boundary"):
            text(record.get(field), "CONSUMER_USE_UNPAID:" + field, 20)
        body_uses = record["body_use_evidence"]
        need(isinstance(body_uses, dict) and set(body_uses) == set(use["uses"]),
             "CONSUMER_USE_UNPAID:BODY_REVIEW_SCOPE")
        source = environment["generation_inputs"]["current_local_sources"][actual["declaring_module"]]
        for parent in use["uses"]:
            witness = object_value(body_uses[parent], "BOUNDED_CONSUMER_BODY_REVIEW", {
                "schema", "consumer_body_artifact_identity_sha256", "consumer_type_expr_sha256",
                "actual_body_dependency_path", "source_application", "mathematical_argument"})
            need(witness["schema"] == "MATH_ASSET_BOUNDED_BODY_USE_V1"
                 and witness["consumer_body_artifact_identity_sha256"] == binding["body_artifact_identity_sha256"]
                 and witness["consumer_type_expr_sha256"] == actual["type_expr_sha256"],
                 "CONSUMER_USE_UNPAID:BOUNDED_BODY_STALE")
            source_use = object_value(witness["source_application"], "BOUNDED_SOURCE_APPLICATION",
                                      {"path", "sha256", "excerpt"})
            need(source_use["path"] == source["path"] and source_use["sha256"] == source["sha256"],
                 "CONSUMER_USE_UNPAID:SOURCE_APPLICATION_STALE")
            excerpt = text(source_use["excerpt"], "BOUNDED_SOURCE_APPLICATION_EXCERPT", 5)
            raw_source = bound_bytes(root, {"path": source["path"], "sha256": source["sha256"]}).decode("utf-8-sig")
            need(excerpt in raw_source, "CONSUMER_USE_UNPAID:SOURCE_APPLICATION_EXCERPT")
            text(witness["mathematical_argument"], "CONSUMER_BODY_MATHEMATICAL_USE", 30)
            path = _dependency_path(environment["declarations"], use["declaration"], parent)
            need(bool(path) and witness["actual_body_dependency_path"] == path,
                 "CONSUMER_USE_UNPAID:ACTUAL_PROOF_DEPENDENCY")
            need(set(path[1:-1]) <= set(contract["critical_declarations"]) | set(contract["declarations"]),
                 "CONSUMER_USE_UNPAID:UNREVIEWED_ALIAS_EXPANSION")
            paths.append({"consumer": use["declaration"], "parent": parent,
                          "actual_body_dependency_path": path,
                          "proof_body_binding": actual["body_artifact_identity"],
                          "body_use_assurance": "ACTUAL_BODY_DEPENDENCY_AND_BOUND_SOURCE_APPLICATION_REVIEWED_BY_DISTINCT_AUTHOR_AND_MAIN",
                          "machine_boundary": "The artifact/FQN binding is not a proof-expression hash. Actual body edges, full types, source application, premise discharge and independent mathematical review are separate obligations."})
    return paths



def _bounded_ancestor_acceptance_gate(contract: dict, environment: dict) -> None:
    """Final certification guard; review helpers do not settle imported parents.

    The current bounded extractor intentionally leaves this obligation unpaid.
    Its exact output is independently reconstructed by basis_environment, so a
    receipt writer cannot set this Boolean to turn an observation into a paid
    parent closure. A future bridge needs its own reviewed validator/schema.
    """
    if "bounded_inspection" not in contract:
        return
    tree = environment.get("dependency_tree")
    need(environment.get("schema") == "BASIS_BOUNDED_ENVIRONMENT_V1"
         and isinstance(tree, dict)
         and tree.get("schema") == "BASIS_BOUNDED_DEPENDENCY_TREE_V1"
         and tree.get("complete_ancestor_acceptance") is True
         and tree.get("unpaid_external_declarations") == {}
         and tree.get("unpaid_external_modules") == [],
         "SOURCE_OR_L2_STALE:BOUNDED_ANCESTOR_CLOSURE_UNPAID")
