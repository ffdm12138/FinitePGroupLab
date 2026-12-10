"""Fail-closed validation of Main-accepted, asset-scoped base receipts.

This validates evidence contracts, NOT mathematics or issuer honesty. A trusted
Main/verifier must actually obtain the logs and independent semantic review.
No command in this module issues a certificate, runs Lean or changes a registry.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from basis_inventory import BasisError, canonical_hash, file_hash, inside_file, read_json
from basis_semantics import validate_semantic_dossier
from basis_environment import validate_environment_evidence
from asset_semantics_v2 import (PROFILE, ACCEPTANCE_SCHEMA, VALID, validate_profile_contract,
                                validate_current_asset_certificate)

KINDS = ("kernel", "axioms", "semantic", "dependencies")
STANDARD_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
SIX_GATES = ("source_check", "semantic_check", "counterexample_check", "kernel",
             "dependency_closed", "provenance")


def require(condition: bool, message: str) -> None:
    if not condition: raise BasisError(message)


def sha(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def strings(value: Any, name: str, *, empty: bool = False) -> list[str]:
    require(isinstance(value, list) and all(isinstance(x, str) and x for x in value), f"BAD_LIST:{name}")
    require(empty or bool(value), f"EMPTY_LIST:{name}")
    require(len(value) == len(set(value)), f"DUPLICATE_LIST_MEMBER:{name}")
    return value


def validate_portfolio(value: Any) -> list[dict[str, Any]]:
    require(isinstance(value, dict) and value.get("schema") == "TRUSTED_BASE_PORTFOLIO_V1", "PORTFOLIO_SCHEMA")
    assets = value.get("assets")
    require(isinstance(assets, list) and bool(assets), "EMPTY_PORTFOLIO")
    by_id: dict[str, Any] = {}
    for c in assets:
        require(isinstance(c, dict), "ASSET_NOT_OBJECT")
        for field in ("asset_id", "family", "purpose", "domain", "statement_track"):
            require(isinstance(c.get(field), str) and bool(c[field].strip()), f"MISSING_CONTRACT_FIELD:{field}")
        require(c["asset_id"] not in by_id, f"DUPLICATE_ASSET:{c['asset_id']}")
        require(c["statement_track"] in {"INFRASTRUCTURE", "SOURCE_LITERAL", "APPLICATION_DOMAIN",
                "CORRECTED", "CONDITIONAL"}, f"BAD_TRACK:{c['asset_id']}")
        for field in ("modules", "declarations", "source_files", "consumer_theorem_ids", "dependency_asset_ids"):
            strings(c.get(field), field, empty=field in {"source_files", "consumer_theorem_ids", "dependency_asset_ids"})
        require(c.get("claim_status") == "CONTRACT_ONLY_NOT_CERTIFIED", "CONTRACT_MUST_NOT_SELF_CERTIFY")
        require(isinstance(c.get("counterexample_questions"), list) and bool(c["counterexample_questions"]), "NO_SEMANTIC_TESTS")
        validate_profile_contract(c)
        by_id[c["asset_id"]] = c
    seen, active = set(), set()
    def visit(key: str) -> None:
        require(key in by_id, f"UNKNOWN_ASSET_DEPENDENCY:{key}")
        require(key not in active, f"ASSET_DEPENDENCY_CYCLE:{key}")
        if key in seen: return
        active.add(key)
        for dep in by_id[key]["dependency_asset_ids"]: visit(dep)
        active.remove(key); seen.add(key)
    for key in by_id: visit(key)
    return assets


def legacy_gate_complete(gate: dict[str, Any]) -> bool:
    # Historical registry admission; NOT fresh proof evidence.
    return all(gate.get(k) in (1, True) for k in SIX_GATES) and gate.get("unverified_legacy") == 0


def validate_asset_certificate(root: Path, contract: dict[str, Any], snapshot: dict[str, Any],
                               cert: dict[str, Any] | None) -> dict[str, Any]:
    """All four slots must refer to actual, hash-bound receipts and raw evidence.

    Semantic review is a separately issued judgment, not a machine proof of
    natural-language equivalence. Its limits are part of the return contract.
    """
    if cert is None:
        return {"status": "NOT_REVALIDATED", "reasons": ["CURRENT_ASSET_CERTIFICATE_MISSING"]}
    try:
        require("certification_subject" not in contract, "HELPER_REQUIRES_CURRENT_LEAF_L4")
        require(isinstance(cert, dict), "CERTIFICATE_NOT_OBJECT")
        require(cert.get("schema") == "TRUSTED_BASE_ACCEPTANCE_V1", "CERTIFICATE_SCHEMA")
        require(cert.get("asset_id") == contract["asset_id"], "ASSET_ID_MISMATCH")
        require(cert.get("snapshot_sha256") == snapshot["snapshot_sha256"], "STALE_SNAPSHOT")
        require(cert.get("contract_sha256") == canonical_hash(contract), "STALE_CONTRACT")
        actor, reviewer = cert.get("producer_run_id"), cert.get("reviewer_run_id")
        require(isinstance(actor, str) and bool(actor) and isinstance(reviewer, str) and bool(reviewer)
                and actor != reviewer, "INDEPENDENT_REVIEW_ID_REQUIRED")
        require(cert.get("accepted_by") == "MAIN_VERIFIER", "MAIN_ACCEPTANCE_REQUIRED")
        receipts = cert.get("receipts")
        require(isinstance(receipts, dict) and set(receipts) == set(KINDS), "RECEIPT_SLOTS_INCOMPLETE")
        type_hashes = cert.get("elaborated_type_sha256")
        require(isinstance(type_hashes, dict) and set(type_hashes) == set(contract["declarations"])
                and all(sha(h) for h in type_hashes.values()), "EXACT_DECLARATION_TYPES_REQUIRED")
        challenge = cert.get("challenge")
        require(isinstance(challenge, dict) and sha(challenge.get("sha256")), "FROZEN_CHALLENGE_REQUIRED")
        challenge_path = challenge.get("path", "")
        require(isinstance(challenge_path, str) and challenge_path.startswith("docs/architecture/receipts/"), "CHALLENGE_OUTSIDE_OWNER")
        require(file_hash(root, challenge_path) == challenge["sha256"], "CHALLENGE_HASH_MISMATCH")
        specification = read_json(root, challenge_path)
        require(isinstance(specification, dict) and specification.get("schema") == "TRUSTED_BASE_CHALLENGE_V1"
                and specification.get("asset_id") == contract["asset_id"], "CHALLENGE_IDENTITY")
        require(specification.get("snapshot_sha256") == snapshot["snapshot_sha256"]
                and specification.get("elaborated_type_sha256") == type_hashes, "CHALLENGE_TYPE_OR_DEFINITION_MISMATCH")
        require(specification.get("specifier_run_id") not in (None, "", actor)
                and specification.get("status") == "FIXED_BEFORE_PROOF", "INDEPENDENT_SPECIFICATION_REQUIRED")
        require(not snapshot["lexical_risks"], "LEXICAL_TRUST_FLAGS_REQUIRE_RESOLUTION")
        environment: dict[str, Any] | None = None
        environment_ref: dict[str, Any] | None = None
        for kind in ("kernel", "axioms", "dependencies", "semantic"):
            ref = receipts[kind]
            require(isinstance(ref, dict) and sha(ref.get("sha256")), f"BAD_RECEIPT_REF:{kind}")
            rel = ref.get("path", "")
            require(isinstance(rel, str) and rel.startswith("docs/architecture/receipts/"), f"RECEIPT_OUTSIDE_OWNER:{kind}")
            require(file_hash(root, rel) == ref["sha256"], f"RECEIPT_HASH_MISMATCH:{kind}")
            r = read_json(root, rel)
            require(isinstance(r, dict) and r.get("schema") == "TRUSTED_BASE_RECEIPT_V1"
                    and r.get("kind") == kind, f"RECEIPT_KIND_SCHEMA:{kind}")
            require(r.get("asset_id") == contract["asset_id"] and r.get("snapshot_sha256") == snapshot["snapshot_sha256"]
                    and r.get("contract_sha256") == canonical_hash(contract), f"RECEIPT_IDENTITY:{kind}")
            require(r.get("status") == "PASS" and r.get("execution_status") == "EXECUTED"
                    and type(r.get("exit_code")) is int and r["exit_code"] == 0, f"RECEIPT_NOT_EXECUTED_PASS:{kind}")
            require(r.get("elaborated_type_sha256") == type_hashes, f"RECEIPT_TYPE_MISMATCH:{kind}")
            raw = r.get("raw_evidence")
            require(isinstance(raw, dict) and sha(raw.get("sha256")), f"RAW_EVIDENCE_REQUIRED:{kind}")
            require(file_hash(root, raw.get("path", "")) == raw["sha256"], f"RAW_EVIDENCE_HASH:{kind}")
            require(inside_file(root, raw["path"]).stat().st_size > 0, f"EMPTY_RAW_EVIDENCE:{kind}")
            if kind == "kernel":
                require(isinstance(r.get("build_id"), str) and bool(r["build_id"])
                        and r.get("command_origin") == "MAIN_CANONICAL_BUILDER", "BROKER_PROVENANCE_REQUIRED")
                covered = set(strings(r.get("checked_modules"), "checked_modules"))
                require(set(contract["modules"]) <= covered, "KERNEL_MODULE_SCOPE_INCOMPLETE")
                require(r.get("replay_status") == "PASS" and r.get("replay_checker") == "leanchecker",
                        "INDEPENDENT_ENVIRONMENT_REPLAY_REQUIRED")
                replay = r.get("replay_raw_evidence")
                require(isinstance(replay, dict) and sha(replay.get("sha256")), "REPLAY_LOG_REQUIRED")
                require(file_hash(root, replay.get("path", "")) == replay["sha256"]
                        and inside_file(root, replay["path"]).stat().st_size > 0, "REPLAY_LOG_HASH_OR_EMPTY")
                environment_ref = r.get("environment_evidence")
                environment = validate_environment_evidence(root, contract, snapshot, environment_ref)
                require(r["build_id"] == environment["broker_job"]["build_id"],
                        "KERNEL_BROKER_BUILD_ID_NOT_ACTUAL")
                require(r["checked_modules"] == environment["checked_modules"],
                        "KERNEL_CHECKED_MODULES_NOT_ACTUAL")
                actual_types = {name: environment["declarations"][name]["type_sha256"]
                                for name in contract["declarations"]}
                require(type_hashes == actual_types, "CERTIFICATE_TYPES_NOT_ACTUAL_ENVIRONMENT")
                actual_raw = {item["role"]: {"path": item["path"], "sha256": item["sha256"]}
                              for item in environment["raw_evidence"]}
                require(raw == actual_raw["inspection"], "KERNEL_RAW_NOT_ACTUAL_ENVIRONMENT")
                require(replay in [value for role, value in actual_raw.items() if role.startswith("replay:")],
                        "KERNEL_REPLAY_LOG_NOT_ACTUAL_ENVIRONMENT")
            elif kind == "axioms":
                axs = r.get("axioms_by_declaration")
                require(isinstance(axs, dict) and set(axs) == set(contract["declarations"]), "AXIOM_SCOPE_INCOMPLETE")
                for name, values in axs.items():
                    require(set(strings(values, f"axioms:{name}", empty=True)) <= STANDARD_AXIOMS,
                            f"NONSTANDARD_AXIOM:{name}")
                require(environment is not None and r.get("environment_evidence") == environment_ref,
                        "AXIOM_ENVIRONMENT_BINDING_REQUIRED")
                require({name: sorted(values) for name, values in axs.items()} == {
                    name: environment["axioms_by_declaration"][name] for name in contract["declarations"]},
                    "AXIOMS_NOT_ACTUAL_ENVIRONMENT")
                require(raw == {"path": next(item["path"] for item in environment["raw_evidence"]
                                              if item["role"] == "inspection"),
                                "sha256": next(item["sha256"] for item in environment["raw_evidence"]
                                                if item["role"] == "inspection")},
                        "AXIOM_RAW_NOT_ACTUAL_ENVIRONMENT")
            elif kind == "semantic":
                require(r.get("reviewer_run_id") == reviewer and r.get("producer_run_id") == actor,
                        "SEMANTIC_REVIEW_IDENTITY")
                require(r.get("reviewer_had_actor_transcript") is False, "REVIEW_IS_NOT_INDEPENDENT")
                require(r.get("statement_track") == contract["statement_track"], "SEMANTIC_TRACK_MISMATCH")
                require(r.get("open_obligations") == [] and r.get("counterexample_review") == "PASS",
                        "SEMANTIC_OR_COUNTEREXAMPLE_DEBT")
                require(r.get("definitions_and_instances_reviewed") is True, "DEFINITION_REVIEW_REQUIRED")
                dossier_ref = r.get("mathematical_dossier")
                require(isinstance(dossier_ref, dict) and sha(dossier_ref.get("sha256")),
                        "SEMANTIC_DOSSIER_REQUIRED")
                dossier_path = dossier_ref.get("path", "")
                require(isinstance(dossier_path, str) and
                        dossier_path.startswith("docs/architecture/receipts/"),
                        "SEMANTIC_DOSSIER_OUTSIDE_OWNER")
                require(file_hash(root, dossier_path) == dossier_ref["sha256"],
                        "SEMANTIC_DOSSIER_HASH_MISMATCH")
                require(environment is not None and r.get("environment_evidence") == environment_ref,
                        "SEMANTIC_ENVIRONMENT_BINDING_REQUIRED")
                validate_semantic_dossier(root, read_json(root, dossier_path), contract, snapshot,
                                          type_hashes, environment=environment, actor=actor,
                                          specifier=specification["specifier_run_id"],
                                          reviewer=reviewer)
            else:
                require(environment is not None and r.get("environment_evidence") == environment_ref,
                        "DEPENDENCY_ENVIRONMENT_BINDING_REQUIRED")
                require(r.get("local_module_closure") == snapshot["local_module_closure"], "DEPENDENCY_CLOSURE_MISMATCH")
                require(r.get("external_dependencies_verified") is True and r.get("open_proof_debts") == [],
                        "DEPENDENCY_OR_VENDOR_DEBT")
        return {"status": "EVIDENCE_VALID", "reasons": [],
                "assurance_limit": "Valid Main-issued evidence contract, not proof of issuer honesty or semantic-review infallibility."}
    except (BasisError, TypeError, KeyError, OSError, ValueError) as exc:
        return {"status": "INVALID_OR_STALE", "reasons": [str(exc)]}


def validate_asset_acceptance(root: Path, contract: dict[str, Any], snapshot: dict[str, Any],
                              cert: dict[str, Any] | None) -> dict[str, Any]:
    """Explicit dispatch only; never turn a failed V1 into ordinary V2."""
    profile = contract.get("assurance_profile")
    if profile == PROFILE:
        return validate_current_asset_certificate(root, contract, snapshot, cert)
    if profile is not None:
        return {"status": "INVALID_OR_STALE", "reasons": ["PROFILE_MISMATCH:CONTRACT"]}
    if isinstance(cert, dict) and (cert.get("schema") == ACCEPTANCE_SCHEMA or "profile" in cert):
        return {"status": "INVALID_OR_STALE", "reasons": ["PROFILE_MISMATCH:LEGACY_CONTRACT"]}
    return validate_asset_certificate(root, contract, snapshot, cert)
