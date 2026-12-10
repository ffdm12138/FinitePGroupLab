"""Author exclusions with historical provenance; never an execution identity.

Main's official, contract-bound event and hash-bound historical records are
operational provenance anchors. They do not prove human identity or confer any
review, response, task, native-proof, L3, L4, or certification authority.
review_run_identity.participant/review_window deliberately remain unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import review_run_identity as run_identity
from basis_inventory import canonical_hash
from public_evidence_io import (bound_bytes, bound_json, need, object_value,
                                ref_key, text, timestamp)

ROLE = "AUTHOR_EXCLUSION_ONLY"
KIND = "MATH_ASSET_AUTHOR_EXCLUSION_PROVENANCE_V1"


@dataclass(frozen=True)
class AuthorExclusions:
    declared_ids: tuple[str, ...]
    excluded_ids: frozenset[str]
    provenance_reads: tuple[dict[str, str], ...]


def _aliases(actor: str) -> frozenset[str]:
    # This is exclusion expansion, never an authentication-name conversion.
    return frozenset({"/root", "MAIN"} if actor in {"/root", "MAIN"} else {actor})


def _historical_author(root, conn, record, contract, review):
    object_value(record, "AUTHOR_EXCLUSION_REFERENCE",
                 {"owner_role", "actor_id", "provenance_event_id"})
    actor = text(record["actor_id"], "AUTHOR_EXCLUSION_ACTOR")
    need(record["owner_role"] == ROLE and actor in contract["author_actor_ids"],
         "AUTHOR_EXCLUSION_NOT_REGISTERED_AUTHOR")
    need(review.get("owner_role") == "CHILD_WORKER",
         "AUTHOR_EXCLUSION_REQUIRES_GENUINE_REVIEW_RUN")
    claim = run_identity.official_event(conn, review["claim_event_id"])
    event = run_identity.official_event(conn, record["provenance_event_id"])
    need(event["event_type"] == "PROGRESS" and event["agent"] == "MAIN",
         "AUTHOR_EXCLUSION_OFFICIAL_MAIN_ANCHOR")
    text(event["task_id"], "AUTHOR_EXCLUSION_MAIN_TASK")
    text(event["run_id"], "AUTHOR_EXCLUSION_MAIN_RUN")
    payload = object_value(event["payload"], "AUTHOR_EXCLUSION_EVENT_FIELDS",
        {"kind", "asset_id", "contract_sha256", "actor_id",
         "attribution", "historical_main_review"})
    need(payload["kind"] == KIND and payload["asset_id"] == contract["asset_id"]
         and payload["contract_sha256"] == canonical_hash(contract)
         and payload["actor_id"] == actor,
         "AUTHOR_EXCLUSION_EXACT_CONTRACT_SCOPE")
    need(event["event_id"] < claim["event_id"]
         and timestamp(event["ts"]) <= timestamp(claim["ts"]),
         "AUTHOR_EXCLUSION_ANCHOR_MUST_PRECEDE_FRESH_CLAIM")

    attribution = object_value(payload["attribution"], "AUTHOR_EXCLUSION_ATTRIBUTION",
                               {"reference", "field"})
    reference = object_value(attribution["reference"], "AUTHOR_EXCLUSION_SOURCE_REF",
                             {"path", "sha256"})
    main_ref = object_value(payload["historical_main_review"],
                            "AUTHOR_EXCLUSION_HISTORICAL_MAIN_REF", {"path", "sha256"})
    historical = bound_json(root, main_ref)
    need(historical.get("main_reader") in {"/root", "MAIN"}
         and historical.get("formal_L3") is False
         and historical.get("native_credit") is False,
         "AUTHOR_EXCLUSION_AUXILIARY_MAIN_RECORD")
    need(timestamp(historical.get("at_utc")) < timestamp(event["ts"]),
         "AUTHOR_EXCLUSION_HISTORICAL_TIME")
    files = historical.get("files")
    full_reads = historical.get("full_text_read")
    need(isinstance(files, list) and 1 <= len(files) <= 32
         and isinstance(full_reads, list)
         and all(isinstance(name, str) for name in full_reads),
         "AUTHOR_EXCLUSION_HISTORICAL_MANIFEST")
    reads = {ref_key(main_ref): main_ref}
    for item in files:
        item = object_value(item, "AUTHOR_EXCLUSION_HISTORICAL_FILE")
        need({"path", "sha256", "bytes"} <= set(item)
             and type(item["bytes"]) is int and item["bytes"] > 0,
             "AUTHOR_EXCLUSION_HISTORICAL_FILE_FIELDS")
        bound = {"path": item["path"], "sha256": item["sha256"]}
        need(ref_key(bound) not in reads
             and (bound["path"] in full_reads or Path(bound["path"]).name in full_reads),
             "AUTHOR_EXCLUSION_OLD_MAIN_FULL_READ")
        raw = bound_bytes(root, bound)
        need(len(raw) == item["bytes"], "AUTHOR_EXCLUSION_HISTORICAL_BYTES")
        reads[ref_key(bound)] = bound

    field = attribution["field"]
    need(field in {"author", "main_reader"}, "AUTHOR_EXCLUSION_ATTRIBUTION_FIELD")
    if field == "author":
        need(ref_key(reference) in reads and reference != main_ref,
             "AUTHOR_EXCLUSION_UNREVIEWED_ATTRIBUTION")
        source = bound_json(root, reference)
        need(source.get("author") == actor, "AUTHOR_EXCLUSION_ATTRIBUTION_ACTOR")
        text(source.get("role_disclosure"), "AUTHOR_EXCLUSION_CONTRIBUTION_DISCLOSURE", 20)
        need(timestamp(source.get("source_observation_utc"))
             <= timestamp(historical["at_utc"]), "AUTHOR_EXCLUSION_OBSERVATION_ORDER")
    else:
        need(reference == main_ref and actor == historical["main_reader"]
             and actor in {"/root", "MAIN"}, "AUTHOR_EXCLUSION_CANONICAL_MAIN_PROVENANCE")
    return actor, tuple(reads.values())


def author_exclusions(root: Path, conn, identities: Any, main_refs: list,
                      contract: dict) -> AuthorExclusions:
    """Authenticate the real reviewer, then build only the immutable author deny-set."""
    identities = object_value(identities, "DOSSIER_IDENTITIES", {"authors", "reviewer"})
    authors = identities["authors"]
    need(isinstance(authors, list) and bool(authors), "REAL_AUTHORS_REQUIRED")
    review = identities["reviewer"]
    reviewer = run_identity.participant(conn, review, main_refs)
    ids, excluded, reads = [], set(), {}
    for record in authors:
        record = object_value(record, "REVIEW_IDENTITY")
        if record.get("owner_role") == ROLE:
            actor, provenance = _historical_author(root, conn, record, contract, review)
            reads.update((ref_key(ref), ref) for ref in provenance)
        else:
            actor = run_identity.participant(conn, record, main_refs)
        ids.append(actor)
        excluded.update(_aliases(actor))
    need(len(ids) == len(set(ids)) and set(ids) == set(contract["author_actor_ids"])
         and reviewer not in excluded,
         "REVIEW_IDENTITY_OR_SCOPE_MISMATCH:DIFFERENT_ACTUAL_AUTHOR")
    return AuthorExclusions(tuple(ids), frozenset(excluded), tuple(reads.values()))


def refuse_exclusion_only_response(authors: Any, response_actor: Any) -> None:
    """A provenance-only author cannot be treated as a newly acting respondent."""
    need(isinstance(authors, list), "REAL_AUTHORS_REQUIRED")
    excluded = set()
    for record in authors:
        record = object_value(record, "REVIEW_IDENTITY")
        if record.get("owner_role") == ROLE:
            excluded.update(_aliases(text(record.get("actor_id"), "AUTHOR_EXCLUSION_ACTOR")))
    need(response_actor not in excluded, "AUTHOR_EXCLUSION_HAS_NO_ACTION_AUTHORITY")
