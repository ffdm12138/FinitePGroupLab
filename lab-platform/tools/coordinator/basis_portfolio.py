"""Read-only basis assurance and agent packets over the existing truth registries.

There is no second task database, auto-promotion, process spawn or Lean command.
Legacy CORE is preserved; current certified-export readiness is a separate axis.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path
from typing import Any

from basis_evidence import legacy_gate_complete, validate_asset_acceptance, validate_portfolio
from asset_semantics_v2 import public_file, strict_json
from asset_semantics_v2 import (PROFILE, LEGACY_PROFILE, VALID, read_json_strict, read_rows_strict)
from basis_inventory import BasisError, asset_snapshot, canonical_hash, inventory, read_json, read_rows
from scoped_l4_read_snapshot_r122 import current
import asset_semantics_v2 as semantics
import theorem_tree_lineage as lineage
import basis_inventory as generation
import basis_replay
from scoped_l4_read_snapshot_r122 import evaluation
from theorem_tree_lineage import independent_report_observations

PORTFOLIO = "docs/registry/base_contracts.json"
CERTIFICATES = "docs/registry/base_certificates.jsonl"


import theorem_tree_lineage as _static_theorem_tree_lineage


def semantic_review_capability() -> dict[str, Any]:
    """Advertise the current verifier's unpaid operational prerequisite.

    Keep this in step with basis_semantics.validate_semantic_dossier and its
    fail-closed regression tests. This is a capability declaration, not evidence
    that any particular reviewer did or did not run.
    """
    return {
        "status": "CONTROLLED_REVIEW_INTEGRATION_REQUIRED",
        "reason": "SEMANTIC_INDEPENDENT_SESSION_ACCESS_EVIDENCE_UNSUPPORTED",
        "authority": "tools/coordinator/basis_semantics.py:validate_semantic_dossier",
        "required_evidence": "Trusted host-observed reviewer sessions and enforced access boundaries bound to the frozen inputs.",
        "boundary": "Distinct run IDs, blind flags or self-authored logs do not satisfy the current validator.",
    }


def report(root: Path) -> dict[str, Any]:
    root = root.resolve()
    portfolio = read_json_strict(root, PORTFOLIO)
    contracts = validate_portfolio(portfolio)
    objects = read_rows(root, "docs/registry/objects.jsonl", "object_id")
    gates = read_rows(root, "docs/registry/object_gates.jsonl", "object_id")
    theorems = read_rows(root, "docs/registry/theorems.jsonl", "theorem_id")
    certs = read_rows_strict(root, CERTIFICATES, "asset_id")
    inv = inventory(root)
    by_id = {c["asset_id"]: c for c in contracts}
    unknown = set(certs) - set(by_id)
    if unknown: raise BasisError(f"CERTIFICATE_UNKNOWN_ASSET:{sorted(unknown)}")
    assets: dict[str, Any] = {}
    for c in contracts:
        key = c["asset_id"]
        missing = set(c["consumer_theorem_ids"]) - set(theorems)
        if missing: raise BasisError(f"UNKNOWN_CONSUMERS:{key}:{sorted(missing)}")
        oid = c.get("legacy_object_id")
        if oid and oid not in objects: raise BasisError(f"MISSING_LEGACY_OBJECT:{oid}")
        bound = {"object": objects.get(oid, {}), "gate": gates.get(oid, {})}
        snap = asset_snapshot(root, c, inv, bound)
        verdict = validate_asset_acceptance(root, c, snap, certs.get(key))
        current_v2 = c.get("assurance_profile") == PROFILE
        evidence = ({"status": "PROFILE_NOT_LEGACY_V1",
                     "reasons": ["CURRENT_MATH_ASSET_V2_DOES_NOT_SATISFY_LEGACY_V1"]}
                    if current_v2 else verdict)
        assets[key] = {"asset_id": key, "family": c["family"], "statement_track": c["statement_track"],
                       "legacy_core": objects.get(oid, {}).get("core_status", "NOT_REGISTERED_AS_CORE"),
                       "legacy_gates_complete": legacy_gate_complete(gates.get(oid, {})),
                       "current_evidence": evidence, "snapshot": snap, "contract": c,
                       "current_asset_evidence": verdict if current_v2 else {
                           "status": "NOT_APPLICABLE_PROFILE", "profile": PROFILE,
                           "reasons": ["LEGACY_CONTRACT_NOT_MIGRATED_TO_V2"]},
                       "assurance_profile": PROFILE if current_v2 else LEGACY_PROFILE}
    visited: set[str] = set()
    def readiness(key: str) -> bool:
        if key in visited: return assets[key]["export_ready"]
        item = assets[key]
        deps = item["contract"]["dependency_asset_ids"]
        bad = [d for d in deps if not readiness(d)]
        item["blocking_asset_dependencies"] = bad
        item["export_ready"] = item["current_evidence"]["status"] == "EVIDENCE_VALID" and not bad
        visited.add(key)
        return item["export_ready"]
    for key in assets: readiness(key)
    visited_v2: set[str] = set()
    def v2_readiness(key: str) -> bool:
        if key in visited_v2:
            return assets[key]["asset_reuse_ready"]
        item = assets[key]
        if item["assurance_profile"] != PROFILE:
            item["asset_reuse_ready"] = False
            item["asset_reuse_blockers"] = ["PROFILE_MISMATCH:NOT_V2"]
        else:
            for dep in item["contract"]["dependency_asset_ids"]:
                v2_readiness(dep)
            blockers = asset_dependency_errors(assets, item["contract"])
            item["asset_reuse_blockers"] = blockers
            item["asset_reuse_ready"] = item["current_asset_evidence"]["status"] == VALID and not blockers
        visited_v2.add(key)
        return item["asset_reuse_ready"]
    for key in assets: v2_readiness(key)
    source_rows = []
    for key, row in theorems.items():
        terminal = row.get("proof_terminal_status", "UNKNOWN")
        notes = []
        if terminal == "SOURCE_PROOF_FULL" and row.get("source_status") == "EXTERNAL_DEPENDENCY":
            notes.append("PROOF_SOURCE_PROVENANCE_AXES_NEED_EXPLICIT_RECONCILIATION")
        if row.get("axiom_status") != "lean_std": notes.append("AXIOM_RECORD_NOT_CURRENT_STANDARD")
        source_rows.append({"theorem_id": key, "terminal": terminal, "source_status": row.get("source_status"),
                            "assurance_flags": notes,
                            "basis_contracts": [c["asset_id"] for c in contracts if key in c["consumer_theorem_ids"]]})
    return {"schema": "TRUSTED_BASE_REPORT_V1", "assurance_state":
            "SCOPED_BASE_EVIDENCE_READY" if all(a["export_ready"] for a in assets.values()) else "REVALIDATION_REQUIRED",
            "base_export_ready": all(a["export_ready"] for a in assets.values()),
            "full_thesis_claim_allowed": False,
            "full_thesis_authority": "coord.py completion-check and its bound independent certificate; not this report",
            "assets": assets, "inventory": inv, "source_rows": source_rows,
            "semantic_review_capability": semantic_review_capability(),
            "current_asset_v2_capability": {
                "profile": PROFILE, "status": "IMPLEMENTED_REQUIRES_EXECUTED_PILOT",
                "required_environment": "Validated separate type_dependencies/body_dependencies; ordinary old extraction is insufficient for consumer-use acceptance.",
                "assurance": "Different actual author plus actual Main-only anchored review; disclosed shared-host/nonblind, no technical host isolation."},
            "counts": {"basis_contracts": len(assets), "scoped_export_ready": sum(a["export_ready"] for a in assets.values()),
                       "current_asset_v2_reuse_ready": sum(a["asset_reuse_ready"] for a in assets.values()),
                       "legacy_core_in_portfolio": sum(a["legacy_core"] == "IN_CORE" for a in assets.values()),
                       "source_terminal": dict(Counter(r["terminal"] for r in source_rows))},
            "limitations": ["Metadata/roles/import scans never prove a theorem.",
                            "Main receipt issuance and reviewer independence remain operational trust assumptions.",
                            "No runtime lease, readiness, active-worker count or queue change is inferred here."]}


def assurance_plan(result: dict[str, Any]) -> list[dict[str, Any]]:
    """A bounded ordered proposal queue; it neither claims nor mints tasks.

    Contracts appear in dependency-first order. Review one coherent package,
    not one task per alias or print command. Useful proof work can run alongside.
    """
    assets = result["assets"]
    ordered: list[str] = []
    def visit(key: str) -> None:
        if key in ordered: return
        for dep in assets[key]["contract"]["dependency_asset_ids"]: visit(dep)
        ordered.append(key)
    for key in assets: visit(key)
    todo = []
    for key in ordered:
        a = assets[key]
        if a["export_ready"]: continue
        c = a["contract"]
        task_key = f"basis:{key}:{a['snapshot']['snapshot_sha256'][:16]}"
        todo.append({"proposal_key": task_key, "asset_id": key,
                     "action": "REVALIDATE_SOURCE_CONTRACT_AND_PROOF_PACKAGE",
                     "consumer_theorem_ids": c["consumer_theorem_ids"],
                     "blocked_on_export": a["blocking_asset_dependencies"],
                     "evidence_reasons": a["current_evidence"]["reasons"],
                     "packet_command": f"python tools/trusted_base.py packet {key}",
                     "runtime_status": "PROPOSAL_ONLY_CHECK_EXISTING_TASKS_AND_LEASES"})
    return todo


def semantic_role_packet(result: dict[str, Any], key: str, role: str) -> dict[str, Any]:
    """Offer distinct read sets; blind reviewers must not receive integrator packets.

    This is workflow separation, not OS-level capability isolation. Main must
    enforce access and independent participants in its actual agent launches.
    """
    if key not in result["assets"]:
        raise BasisError(f"SEMANTIC_ROLE_REQUIRES_BASE_ASSET:{key}")
    c = result["assets"][key]["contract"]
    if role in {"source", "judge"}:
        formal_sources = [p for p in c["source_files"]
                          if Path(p).suffix.casefold() == ".lean"
                          or p.replace("\\", "/").casefold().startswith("finitepgroups/")]
        if formal_sources:
            raise BasisError("SEMANTIC_SOURCE_BINDING_IS_FORMAL_CODE:" + ",".join(formal_sources))
    if role == "source":
        detail = {
            "kind": "BLIND_SOURCE_RECONSTRUCTION",
            "read_set": list(c["source_files"]),
            "source_locator_hint": "Locate the corresponding claim directly from the supplied primary source; previous verdicts and formal declaration names are withheld.",
            "output": "Independently reconstruct all definitions, quantified variables, assumptions, result, intended mathematical domain and exact source citations.",
            "do_not_read": ["FinitePGroups/ production proof and declaration texts",
                            "other reviewers' reports", "prover's chat transcript"],
        }
    elif role == "formal":
        detail = {
            "kind": "BLIND_LEAN_ELABORATION",
            "read_set": [m.replace(".", "/") + ".lean" for m in c["modules"]],
            "declarations": list(c["declarations"]),
            "output": "Inspect elaborated types, hidden typeclass instances, binder domains, definition bodies, aliases, exact conclusions and dependencies.",
            "do_not_read": ["article/ source reconstruction", "other reviewers' reports",
                            "prover's chat transcript"],
        }
    elif role == "judge":
        detail = {
            "kind": "INDEPENDENT_MATHEMATICAL_ADJUDICATION",
            "read_set": [*c["source_files"],
                         *[m.replace(".", "/") + ".lean" for m in c["modules"]]],
            "requires_two_blind_reports": True,
            "output": "Compare source and Lean interpretations mathematically, record exact assumption/conclusion/domain/definition deltas and adversarial examples, then issue a reasoned scoped verdict; do not see prover transcript.",
            "do_not_read": ["prover's chat transcript", "pre-filled PASS receipt"],
        }
    else:
        raise BasisError(f"UNKNOWN_SEMANTIC_REVIEW_ROLE:{role}")
    return {"schema": "MATH_ASSET_SEMANTIC_ROLE_PACKET_V1", "asset_id": key,
            "role": role, "statement_track": c["statement_track"] if role == "judge" else "INDEPENDENT_INTAKE",
            **detail,
            "instructions": "Main must provide strictly the authorized read set and independently tracked run IDs. This JSON alone cannot isolate filesystem access or certify a review.",
            "review_contract": "docs/reference/semantic-adjudication.md",
            "write_authorization": "NONE; obtain Main task/lease before writing any owned review artifact",
            "acceptance": "Review decisions are evidence only. A separate Main/verifier must validate and accept the complete current dossier."}


def packet(root: Path, result: dict[str, Any], key: str, *, role: str = 'integrator') -> dict[str, Any]:
    """Current, minimal task contract. Not a write lease or evidence issuer."""
    if role != "integrator":
        return semantic_role_packet(result, key, role)
    if key == "BASIS-REPLAY-ADAPTER":
        detail = {"kind": "MAIN_VERIFIER_INTEGRATION", "implementation_status": "IMPLEMENTED_REQUIRES_EXECUTED_PILOT",
                  "read_set": ["tools/coordinator/core.py", "tools/coordinator/builds.py",
                               "tools/coordinator/build_runner.py", "tools/coordinator/basis_replay.py", "docs/reference/trusted-base-contract.md"],
                  "named_obligation": "Use Main build-request --build-kind BASIS_REPLAY --target <contracted asset_id>; the finite adapter shares the current Broker budget and needs real pilot evidence.",
                  "acceptance": ["No arbitrary worker shell or command payload; reject unknown modules and path traversal.",
                                 "Use existing queue/lease and total Lake/replay capacity; no new scheduler.",
                                 "Bind real replay logs, toolchain, checked modules and elaborated target to the same candidate.",
                                 "Negative tests for concurrent jobs, stale input, wrong scope and NOT_RUN.",
                                 "One genuinely executed pilot through Main; never turn fixtures into project receipts."],
                  "after_integration": "Revalidate the first small basis package; do not make a new runner per theorem."}
    elif key in result["assets"]:
        a = result["assets"][key]
        c = a["contract"]
        detail = {"kind": "BASIS_REVALIDATION", "contract": c,
                  "snapshot": a["snapshot"], "current_evidence": a["current_evidence"],
                  "read_set": [PORTFOLIO, "docs/design-docs/thesis-trusted-base.md",
                               *c["source_files"], *[m.replace(".", "/") + ".lean" for m in c["modules"]]],
                  "suggested_check_commands": [f"#check {d}" for d in c["declarations"]],
                  "suggested_axiom_commands": [f"#print axioms {d}" for d in c["declarations"]],
                  "review_order": ["Independently state the mathematical object from source and declared domain.",
                                   "Freeze exact elaborated names/types, all instances and bound definitions before proving.",
                                   "Request scoped Broker build, transitive axiom audit and environment replay.",
                                   "A different author independently compares the original S with complete Lean L, domains, counterexamples and actual consumers, and discloses their visibility; do not claim blindness without verified isolation.",
                                   "Main validates raw evidence and snapshots; only Main registers acceptance."]}
    else:
        rows = read_rows(root, "docs/registry/theorems.jsonl", "theorem_id")
        if key not in rows: raise BasisError(f"UNKNOWN_PACKET_TARGET:{key}")
        row = rows[key]
        fields = ("theorem_id", "source_literal", "source_intended", "reconstructed_statement", "source_location",
                  "source_prop_decl", "lean_decl", "proof_terminal_status", "source_status", "assumption_delta",
                  "conclusion_delta", "root_debt", "residual_obligation", "completion_matrix", "dependencies")
        detail = {"kind": "THESIS_PROOF_OR_SOURCE_REPAIR", "theorem": {k: row.get(k) for k in fields},
                  "source_registry_row_sha256": canonical_hash(row),
                  "basis_candidates": [a["asset_id"] for a in result["assets"].values()
                                       if key in a["contract"]["consumer_theorem_ids"]],
                  "review_order": ["Identify the exact source/corrected/application-domain target and real missing premise.",
                                   "Inspect existing paid declarations and conditional interfaces before creating any wrapper.",
                                   "Prove, refute, or discharge one named consumer-bearing obligation.",
                                   "Do not infer base readiness from a legacy CORE tag; consume the exact contract and audit status."]}
        terminal = row.get("proof_terminal_status")
        if terminal == "SOURCE_REFUTED_WITH_KERNEL_CE":
            detail["kind"] = "SOURCE_REPAIR_AND_CONSUMER_REAUDIT"
            detail["route_warning"] = "Do not attempt to prove the already refuted original. Preserve its counterexample, formulate an explicit corrected/application-domain track and repair actual consumers."
        elif terminal == "EXTERNAL_BLOCK":
            detail["kind"] = "EXACT_EXTERNAL_DEPENDENCY_RECONSTRUCTION"
            detail["route_warning"] = "Source-found and cited are not statement-verified or Lean-proved. Locate the exact clause and reconstruct only the dependency needed by consumers."
        elif terminal == "SUMMARY_CLOSED_VIA_HOST":
            detail["route_warning"] = "A host-derived summary is not an independently proved source theorem; inspect the host's exact remaining debt."
        if key == "THESIS-L3.8":
            detail["route_warning"] = "Universal independent four-coordinate bounds have counterexample evidence; preserve sufficient bridges, do not retry as necessary conditions."
            detail["route_evidence"] = "audit/2026-10-08_L38_CaseII_coupled_fibre/README.md"
    tasks = read_rows(root, "docs/dispatch/tasks.jsonl", "task_id")
    candidates = [t["task_id"] for t in tasks.values() if t.get("state") in {"READY", "RUNNING", "CLAIMED", "WAIT_BUILD"}
                  and key in str(t.get("target", "")) + str(t.get("acceptance", ""))]
    return {"schema": "MATH_ASSET_WORKER_PACKET_V1", "target": key, **detail,
            "existing_plan_task_candidates": candidates,
            "write_authorization": "NONE: Main must deduplicate, create/validate/apply if necessary, sync, claim/start and lease exact write_set.",
            "replay_integration_prerequisite": "Current CURRENT_MATH_ASSET_V2 acceptance requires exact current source/artifact lineage and the finite required ancestor closure from a real Main Broker LEAN_FILE run with resource monitoring, plus an actual different-author disclosed NONBLIND S-L review and Main L4. BASIS_REPLAY and other unmonitored kinds defer before the resource lock. The legacy controlled/blind semantic profile remains unsupported and cannot be satisfied by relabeling NONBLIND evidence. Unpaid assets must supply their own required current evidence; the accepted KPR branch does not qualify other assets.",
            "mode_authority": "config/coordinator.toml; flat genuine children in THUNDER, Main executor in SINGLE",
            "build_authority": "Main build-request -> build-drain; no direct worker Lean/Lake/rechecker",
            "forbidden": ["Promoting own result or issuing own acceptance", "Changing frozen statement/definitions to make proof easier",
                          "Treating a citation, conditional premise, model enumeration or proposal as a proved source theorem",
                          "Worktrees/branches, frozen-route reopening, duplicate wrappers, occupancy padding"],
            "resume": {"DONE": "exact paid obligations and artifact identities", "NEXT": "smallest executable unpaid edge",
                       "BLOCKED": "reason and resolver", "AMBIGUOUS": "side effects unconfirmed after timeout"},
            "acceptance_boundary": "Packets plan evidence. Main/verifier checks it. They do not execute work or prove independence."}


def _read_checked_portfolio(root, previous_sha=None):
    path = public_file(root, PORTFOLIO)
    window = current(root)
    held = window.portfolio_input(path) if window is not None else None
    if held is not None:
        raw, digest = held
    else:
        before = path.stat()
        raw = path.read_bytes()
        after = path.stat()
        identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if identity(before) != identity(after) or len(raw) != after.st_size:
            raise BasisError("L4_PORTFOLIO_CHANGED_DURING_READ")
        digest = hashlib.sha256(raw).hexdigest()
    if previous_sha == digest:
        return None, digest
    content = raw.decode("utf-8-sig")
    del raw
    return validate_portfolio(strict_json(content)), digest


def _check_report_inputs(root, ordered, contracts, rows, assets, target_row, *,
                         portfolio_sha, contract_hashes):
    """Bind the assembled report back to its actual source, locks and registry.

    Reopen the named current source files once per distinct current binding.
    The transaction layer still revalidates the entire dynamic proof graph at apply.
    """

    # Authenticate the exact portfolio bytes again. Only a changed portfolio needs
    # a second strict parse. Preserve changes to unrelated contracts when valid.
    changed_contracts, _ = _read_checked_portfolio(root, previous_sha=portfolio_sha)
    if changed_contracts is None:
        current_contracts = contracts
        for key in ordered:
            if canonical_hash(contracts[key]) != contract_hashes[key]:
                raise BasisError("L4_REPORT_REGISTERED_INPUT_CHANGED:" + key)
    else:
        current_contracts = {c["asset_id"]: c for c in changed_contracts}
    current_rows = read_rows_strict(root, CERTIFICATES, "asset_id")
    objects = read_rows(root, "docs/registry/objects.jsonl", "object_id")
    gates = read_rows(root, "docs/registry/object_gates.jsonl", "object_id")
    theorems = read_rows(root, "docs/registry/theorems.jsonl", "theorem_id")
    checked = {}
    for key in ordered:
        c, snap = contracts[key], assets[key]["snapshot"]
        if c != current_contracts.get(key) or current_rows.get(key) != rows.get(key):
            raise BasisError("L4_REPORT_REGISTERED_INPUT_CHANGED:" + key)
        oid = c.get("legacy_object_id")
        if (oid and oid not in objects) or set(c["consumer_theorem_ids"]) - set(theorems):
            raise BasisError("L4_REPORT_REGISTERED_INPUT_CHANGED:" + key)
        bound = {"object": objects.get(oid, {}), "gate": gates.get(oid, {})}
        if canonical_hash(bound) != snap["registry_rows_sha256"]:
            raise BasisError("GENERATION_SCOPED_CURRENT_CONTEXT_CHANGED:" + key)
        verdict = assets[key]["current_asset_evidence"]
        if verdict.get("status") != VALID or verdict.get("acceptance_schema") != lineage.CERTIFICATE_SCHEMA:
            continue
        row = target_row if key == ordered[-1] else rows[key]
        acceptance = semantics.bound_json(root, row["acceptance"])
        refs = [acceptance[field] for field in
                ("environment_evidence", "semantic_dossier", "dependency_evidence", "main_review")]
        refs.extend({"path": p, "sha256": h} for p, h in snap["files"].items())
        for reference in refs:
            path, digest = reference["path"], reference["sha256"]
            previous = checked.get(path)
            if previous is not None and previous[0] != digest:
                raise BasisError("L4_REPORT_SOURCE_BINDINGS_DISAGREE:" + path)
            if previous is None:
                raw = semantics.bound_bytes(root, {"path": path, "sha256": digest})
                previous = checked[path] = (digest, len(raw))
            if "bytes" in reference and reference["bytes"] != previous[1]:
                raise BasisError("L4_REPORT_SOURCE_SIZE_CHANGED:" + path)



def _per_asset_report(root: Path, asset_id: str, proposed=None, *, observed=None, expected_binding=None) -> dict[str, Any]:
    """Use checked named contexts for one explicit generation asset and its deps."""

    root = root.resolve()
    contracts, portfolio_sha = _read_checked_portfolio(root)
    by_id = {c["asset_id"]: c for c in contracts}
    del contracts
    if asset_id not in by_id:
        raise BasisError("UNKNOWN_ASSET:" + str(asset_id))
    if not generation.has_current_generation(by_id[asset_id]):
        return report(root)
    ordered, visited = [], set()
    def select(key: str) -> None:
        if key in visited:
            return
        c = by_id[key]
        if not generation.has_current_generation(c):
            raise BasisError("GENERATION_SCOPED_DEPENDENCY_CONTEXT_REQUIRED:" + key)
        for dep in c["dependency_asset_ids"]:
            select(dep)
        visited.add(key)
        ordered.append(key)
    select(asset_id)
    window = current(root)
    if window is not None:
        window.request_portfolio_ids(ordered)
    objects = read_rows(root, "docs/registry/objects.jsonl", "object_id")
    gates = read_rows(root, "docs/registry/object_gates.jsonl", "object_id")
    theorems = read_rows(root, "docs/registry/theorems.jsonl", "theorem_id")
    certs = read_rows_strict(root, CERTIFICATES, "asset_id")
    unknown = set(certs) - set(by_id)
    if unknown:
        raise BasisError(f"CERTIFICATE_UNKNOWN_ASSET:{sorted(unknown)}")
    by_id = {key: by_id[key] for key in ordered}
    contract_hashes = {key: canonical_hash(by_id[key]) for key in ordered}
    if expected_binding is not None:
        previous = expected_binding.get("assets")
        if (expected_binding.get("schema") != "L4_CHECKED_ACCEPTANCE_INPUTS_R12_V1"
                or not isinstance(previous, list) or len(previous) != len(ordered)):
            raise BasisError("L4_CHECKED_INPUTS_CHANGED")
        for key, old in zip(ordered, previous):
            row = proposed if key == asset_id else certs.get(key)
            if (not isinstance(old, dict) or old.get("asset_id") != key
                    or old.get("contract_sha256") != contract_hashes[key]
                    or old.get("certificate_sha256") != canonical_hash(row)):
                raise BasisError("L4_CHECKED_INPUTS_CHANGED")
    checked_rows = lineage.observed_parent_reports(root, asset_id, proposed, by_id, contract_hashes, certs)
    assets = {}
    for key in ordered:
        c = by_id[key]
        missing = set(c["consumer_theorem_ids"]) - set(theorems)
        if missing:
            raise BasisError(f"UNKNOWN_CONSUMERS:{key}:{sorted(missing)}")
        oid = c.get("legacy_object_id")
        if oid and oid not in objects:
            raise BasisError(f"MISSING_LEGACY_OBJECT:{oid}")
        certificate = proposed if proposed is not None and key == asset_id else certs.get(key)
        incremental = lineage.is_incremental_certificate(root, certificate)
        if incremental:
            checked = checked_rows.pop(key, None)
            if checked is None:
                checked = lineage.checked_report_certificate(root, c, certificate)
            checked_contract, snapshot, verdict = checked
        else:
            context = basis_replay.load_asset(root, key)
            checked_contract, snapshot = context["contract"], context["snapshot"]
        bound = {"object": objects.get(oid, {}), "gate": gates.get(oid, {})}
        if checked_contract != c or snapshot["registry_rows_sha256"] != canonical_hash(bound):
            raise BasisError("GENERATION_SCOPED_CURRENT_CONTEXT_CHANGED:" + key)
        if not incremental:
            verdict = validate_asset_acceptance(root, c, snapshot, certificate)
        assets[key] = {
            "asset_id": key, "family": c["family"], "statement_track": c["statement_track"],
            "legacy_core": objects.get(oid, {}).get("core_status", "NOT_REGISTERED_AS_CORE"),
            "legacy_gates_complete": legacy_gate_complete(gates.get(oid, {})),
            "current_evidence": {"status": "PROFILE_NOT_LEGACY_V1",
                                 "reasons": ["CURRENT_MATH_ASSET_V2_DOES_NOT_SATISFY_LEGACY_V1"]},
            "snapshot": snapshot, "contract": c, "current_asset_evidence": verdict,
            "assurance_profile": PROFILE, "export_ready": False,
            "blocking_asset_dependencies": list(c["dependency_asset_ids"]),
        }
        if observed is not None:
            observed.append({
                "asset_id": key, "contract_sha256": contract_hashes[key],
                "certificate_sha256": canonical_hash(certificate),
                "snapshot_sha256": canonical_hash(snapshot),
                "evidence_sha256": canonical_hash(verdict),
            })
        blockers = asset_dependency_errors(assets, c)
        assets[key]["asset_reuse_blockers"] = blockers
        assets[key]["asset_reuse_ready"] = verdict["status"] == VALID and not blockers
    _check_report_inputs(root, ordered, by_id, certs, assets,
                         proposed if proposed is not None else certs.get(asset_id),
                         portfolio_sha=portfolio_sha, contract_hashes=contract_hashes)
    return {"assets": assets, "proposal_checked": proposed is not None}


def validate_acceptance_proposal(root: Path, proposed: dict[str, Any]) -> list[str]:
    """Main transaction hook: re-evaluate current bytes before accepting a row."""
    return _validate_acceptance_proposal(root, proposed, observed=None)


def validated_acceptance_inputs(root, proposed, *, expected_binding=None):
    """Describe the exact scoped evidence just inspected. This is not a freshness token."""
    observed = []
    errors = _validate_acceptance_proposal(root, proposed, observed=observed, expected_binding=expected_binding)
    if errors or not observed:
        return errors, None
    return errors, {"schema": "L4_CHECKED_ACCEPTANCE_INPUTS_R12_V1", "assets": observed}


def _validate_acceptance_proposal(root, proposed, *, observed, expected_binding=None):
    try:
        with evaluation(root) as window, window.proposal_portfolio(), independent_report_observations():
            key = proposed.get("asset_id")
            r = _per_asset_report(root, key, proposed, observed=observed, expected_binding=expected_binding)
            if key not in r["assets"]:
                raise BasisError(f"UNKNOWN_ACCEPTANCE_ASSET:{key}")
            a = r["assets"][key]
            if a["contract"].get("assurance_profile") == PROFILE:
                existing = read_rows_strict(root, CERTIFICATES, "asset_id").get(key)
                if existing is not None and existing.get("schema") == "TRUSTED_BASE_ACCEPTANCE_V1":
                    raise BasisError("LEGACY_CERTIFICATE_MIGRATION_REQUIRES_EXPLICIT_HISTORY_PRESERVATION")
            if r.get("proposal_checked") and a["current_asset_evidence"]["status"] == "INVALID_OR_STALE_V2":
                return a["current_asset_evidence"]["reasons"]
            # External authorities are mutable. Preserve the final independent read of the proposed root and its actual parents.
            lineage = _static_theorem_tree_lineage
            verdict = (lineage.validate_certificate(root, a["contract"], a["snapshot"], proposed)
                       if lineage.is_incremental_certificate(root, proposed)
                       else validate_asset_acceptance(root, a["contract"], a["snapshot"], proposed))
            if verdict["status"] == VALID:
                return asset_dependency_errors(r["assets"], a["contract"])
            return [] if verdict["status"] == "EVIDENCE_VALID" else verdict["reasons"]
    except (BasisError, OSError, ValueError, TypeError, KeyError) as exc:
        return [str(exc)]


def planner_guidance(root: Path) -> dict[str, str]:
    """Optional read-only integration into existing coord.py plan, never dispatch."""
    if not (root / PORTFOLIO).is_file():
        return {"BASE_ASSURANCE_STATE": "NOT_CONFIGURED"}
    try:
        r = report(root)
        proposals = assurance_plan(r)
        return {"BASE_ASSURANCE_STATE": r["assurance_state"],
                "BASE_SCOPED_EXPORT_READY": str(r["base_export_ready"]).upper(),
                "BASE_ASSURANCE_NEXT": proposals[0]["asset_id"] if proposals else "NONE",
                "BASE_ASSURANCE_PACKET": proposals[0]["packet_command"] if proposals else "NONE",
                "BASE_PRODUCTION_OUTSIDE_ENTRYPOINTS": str(len(r["inventory"]["outside_entrypoints"])),
                "BASE_PARALLEL_RULE": "assurance plus independent source-proof work; proposals are not tasks or leases"}
    except (BasisError, OSError, ValueError, TypeError) as exc:
        return {"BASE_ASSURANCE_STATE": "INPUT_ERROR", "BASE_SCOPED_EXPORT_READY": "FALSE", "BASE_INPUT_ERROR": str(exc)}


def asset_dependency_errors(assets: dict[str, Any], contract: dict[str, Any]) -> list[str]:
    """No dependency profile or scope substitution, including V2 for old V1."""
    failures = []
    for req in contract["dependency_requirements"]:
        dep = assets.get(req["asset_id"])
        if dep is None:
            failures.append("UNKNOWN_ASSET_DEPENDENCY:" + req["asset_id"])
            continue
        dc = dep["contract"]
        if dep["assurance_profile"] != req["profile"]:
            failures.append("PROFILE_MISMATCH:DEPENDENCY:" + req["asset_id"])
        elif canonical_hash(dc) != req["contract_sha256"] or dc.get("accepted_scope") != req["accepted_scope"]:
            failures.append("DEPENDENCY_EXACT_SCOPE_STALE:" + req["asset_id"])
        elif req["profile"] == PROFILE and not dep.get("asset_reuse_ready"):
            failures.append("CURRENT_ASSET_DEPENDENCY_UNPAID:" + req["asset_id"])
        elif req["profile"] == LEGACY_PROFILE and not dep.get("export_ready"):
            failures.append("LEGACY_ASSET_DEPENDENCY_UNPAID:" + req["asset_id"])
    return failures


def asset_check(root: Path, asset_id: str, *, profile: str,
                contract_sha256: str, scope_sha256: str) -> dict[str, Any]:
    """An explicit finite consumer; structural report/check keeps its old meaning."""
    if profile != PROFILE:
        raise BasisError("PROFILE_MISMATCH:ASSET_CHECK_EXPLICIT_V2_REQUIRED")
    r = _per_asset_report(root, asset_id)
    if asset_id not in r["assets"]:
        raise BasisError("UNKNOWN_ASSET:" + asset_id)
    item = r["assets"][asset_id]
    c = item["contract"]
    if item["assurance_profile"] != profile:
        raise BasisError("PROFILE_MISMATCH:ASSET_CHECK_CONTRACT")
    if canonical_hash(c) != contract_sha256 or canonical_hash(c.get("accepted_scope")) != scope_sha256:
        raise BasisError("ASSET_CHECK_EXACT_CONTRACT_OR_SCOPE_MISMATCH")
    return {"schema": "CURRENT_MATH_ASSET_CHECK_V2", "asset_id": asset_id, "profile": profile,
            "contract_sha256": contract_sha256, "scope_sha256": scope_sha256,
            "accepted_scope": c["accepted_scope"], "statement_track": c["statement_track"],
            "snapshot_sha256": item["snapshot"]["snapshot_sha256"],
            "current_asset_evidence": item["current_asset_evidence"],
            "asset_reuse_ready": item["asset_reuse_ready"], "blockers": item["asset_reuse_blockers"],
            "legacy_export_ready": item["export_ready"], "full_thesis_claim_allowed": False,
            "assurance_limit": "Exact ordinary current-asset scope only; not legacy controlled-blind V1, Program completion, ARCH3 acceptance or all-project certification."}
