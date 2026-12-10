"""Pure declaration signature, conclusion and assumption audit.

Native witnesses and receipt issuance remain in their existing owners.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Any, Dict, List, Optional, Set

if __package__:
    from . import lean_source_index as source_index
    from .lean_source_index import LeanEnvironmentIndex, _extract_lean_app_args
else:
    import lean_source_index as source_index
    from lean_source_index import LeanEnvironmentIndex, _extract_lean_app_args

class ProofTerminalStatus(str, Enum):
    # Terminal statuses (can count towards full completion)
    SOURCE_PROOF_FULL = "SOURCE_PROOF_FULL"
    APPLICATION_DOMAIN_PROOF_FULL = "APPLICATION_DOMAIN_PROOF_FULL"
    CORRECTED_SOURCE_PROOF_FULL = "CORRECTED_SOURCE_PROOF_FULL"
    KERNEL_REFUTED = "KERNEL_REFUTED"
    SOURCE_REFUTED_WITH_KERNEL_CE = "SOURCE_REFUTED_WITH_KERNEL_CE"  # legacy alias
    COVERING_PARAMETER_PROOF_FULL = "COVERING_PARAMETER_PROOF_FULL"

    # Definition-interface lock (not a proof-terminal claim)
    DEFINITION_INTERFACE_LOCKED = "DEFINITION_INTERFACE_LOCKED"

    # Non-terminal statuses (never count towards completion)
    PARTIAL_PROOF = "PARTIAL_PROOF"
    CONDITIONAL_REDUCTION = "CONDITIONAL_REDUCTION"
    EXTERNAL_BLOCK = "EXTERNAL_BLOCK"
    EXACT_GAP = "EXACT_GAP"
    OPEN = "OPEN"


TERMINAL_PROOF_STATUSES: Set[str] = {
    ProofTerminalStatus.SOURCE_PROOF_FULL.value,
    ProofTerminalStatus.APPLICATION_DOMAIN_PROOF_FULL.value,
    ProofTerminalStatus.CORRECTED_SOURCE_PROOF_FULL.value,
    ProofTerminalStatus.KERNEL_REFUTED.value,
    ProofTerminalStatus.SOURCE_REFUTED_WITH_KERNEL_CE.value,
}


NON_TERMINAL_PROOF_STATUSES: Set[str] = {
    ProofTerminalStatus.PARTIAL_PROOF.value,
    ProofTerminalStatus.CONDITIONAL_REDUCTION.value,
    ProofTerminalStatus.EXTERNAL_BLOCK.value,
    ProofTerminalStatus.EXACT_GAP.value,
    ProofTerminalStatus.OPEN.value,
}


DISQUALIFIED_NAME_PATTERNS = [
    r"_of_debt\b",
    r"_of_prime_debt\b",
    r"Debt\b",
    r"ExactGap\b",
    r"Oracle\b",
    r"_of_le_three\b",
    r"_in_family\b",
    r"_nonempty\b",
]


LOAD_BEARING_TYPE_PATTERNS = [
    r"\b\w*Debt\w*\b",
    r"\b\w*ExactGap\w*\b",
    r"\b\w*Oracle\w*\b",
    r"\bclassification\b",
]


def _is_valid_universal_arg(arg: str, allowed_names: Set[str]) -> bool:
    """True if arg is a simple bound variable identifier in allowed_names."""
    if (arg.startswith("(") and arg.endswith(")")) or (arg.startswith("{") and arg.endswith("}")):
        inner = arg[1:-1].strip()
    else:
        inner = arg.strip()
    if ":=" in inner:
        _, val = inner.split(":=", 1)
        inner = val.strip()
    if not inner or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", inner):
        return False
    if inner in ("true", "false", "Nat.zero"):
        return False
    if any(op in inner for op in ("*", "+", "-", "/", "%", "^", "<", ">", "=", "≤", "≥", "≠", "∘", "⬝", "!", "::")):
        return False
    return inner in allowed_names


def _audit_proof_assumptions(p_decl, s_decl, failures, extra_assumptions, proof_assumptions,
                             is_conditional_debt, is_circular):
    for b in p_decl.binders:
        proof_assumptions.append(f"{b.names}: {b.type_str}")
        for pat in LOAD_BEARING_TYPE_PATTERNS:
            if re.search(pat, b.type_str, re.IGNORECASE):
                is_conditional_debt = True
                failures.append(f"load_bearing_assumption({b.raw})")
                extra_assumptions.append(b.raw)

    # 3. Check for circular proof: hypothesis equals target (P -> P) or imports target proposition
    target_clean = re.sub(r"\s+", " ", p_decl.target_type).strip()
    s_target_clean = re.sub(r"\s+", " ", s_decl.target_type).strip() if s_decl else ""
    BASIC_TYPES = {"ℕ", "Nat", "Int", "ℤ", "Type", "Type*", "Type _", "Type u", "Prop"}
    for b in p_decl.binders:
        type_clean = re.sub(r"\s+", " ", b.type_str).strip()
        # Extract Fact inner proposition if typeclass
        fact_inner = ""
        m_fact = re.match(r"^Fact\s*\((.+)\)$|^Fact\s+([A-Za-z0-9_.]+)$", type_clean)
        if m_fact:
            fact_inner = re.sub(r"\s+", " ", (m_fact.group(1) or m_fact.group(2))).strip()

        is_candidate_target_hyp = False
        if b.is_hypothesis and type_clean not in BASIC_TYPES:
            is_candidate_target_hyp = True
        elif b.is_typeclass and fact_inner:
            is_candidate_target_hyp = True
            type_clean = fact_inner

        if is_candidate_target_hyp:
            if target_clean and (
                type_clean == target_clean
                or (s_decl and (type_clean == s_target_clean or type_clean == s_decl.name or type_clean == s_decl.short_name))
            ):
                is_circular = True
                failures.append(f"circular_hypothesis_equals_target({b.raw})")
                extra_assumptions.append(f"CIRCULAR: {b.raw}")
            # Hypothesis is named Target or hTarget
            if any(name.lower() in ("h", "htarget", "hdebt", "debt") and (type_clean in target_clean or (s_decl and type_clean in s_decl.name)) for name in b.names):
                is_circular = True
                failures.append(f"circular_target_assumption({b.raw})")
    return is_conditional_debt, is_circular


def _audit_parameterized_source(p_decl, s_decl, proof_scope, p_target, failures):
    if proof_scope not in ("COUNTEREXAMPLE", "APPLICATION_DOMAIN", "CORRECTED_SOURCE"):
        src_is_param_prop = (
            s_decl.kind in ("def", "abbrev", "theorem", "opaque")
            and s_decl.binders
            and re.sub(r"\s+", " ", s_decl.target_type).strip() in {"Prop", "Sort 0", "Sort _"}
        )
        if src_is_param_prop:
            # Typeclass binders are implicit instance arguments.  The
            # proof-side count below intentionally excludes them, so
            # the source-side family count must use the same measure.
            source_term_binders = [
                sb for sb in s_decl.binders if not sb.is_typeclass
            ]
            src_param_names = [
                name for sb in source_term_binders for name in sb.names
            ]
            src_param_count = len(source_term_binders)
            prf_param_count = sum(1 for b in p_decl.binders if not b.is_typeclass)
            prf_names: List[str] = []
            for b in p_decl.binders:
                prf_names.extend(b.names)
            proof_has_universal = bool(
                re.search(r"(^|\s)(∀|forall)\s", p_target)
                or re.search(r"\b∀\b", p_target)
            )
            names_in_target = all(
                (not n) or re.search(rf"\b{re.escape(n)}\b", p_target)
                for n in src_param_names
            ) if src_param_names else True
            # Full form requires proof binders to cover the source parameters;
            # ambient variables are now indexed and populated into p_decl.binders.
            binders_cover = (
                src_param_count > 0
                and prf_param_count >= src_param_count
            )
            full_via_binders = binders_cover and names_in_target and not proof_has_universal
            full_via_forall = proof_has_universal and names_in_target

            applied_special = False
            if s_decl.short_name and (s_decl.short_name in p_target or (s_decl.name and s_decl.name in p_target)):
                app_args = _extract_lean_app_args(p_target, s_decl.short_name)
                if not app_args and s_decl.name:
                    app_args = _extract_lean_app_args(p_target, s_decl.name)

                valid_arg_names = set(prf_names) | set(src_param_names)
                if app_args:
                    clean_args = []
                    for a in app_args:
                        s = a.strip()
                        if (s.startswith("(") and s.endswith(")")) or (s.startswith("{") and s.endswith("}")):
                            s = s[1:-1].strip()
                        if ":=" in s:
                            _, val = s.split(":=", 1)
                            s = val.strip()
                        clean_args.append(s)
                    has_invalid_arg = any(not _is_valid_universal_arg(a, valid_arg_names) for a in app_args)
                    has_duplicate_args = len(set(clean_args)) != len(clean_args)
                    under_applied = len(clean_args) < src_param_count

                    if has_invalid_arg or has_duplicate_args or under_applied or not binders_cover:
                        applied_special = True
                elif not (full_via_binders or full_via_forall):
                    applied_special = True
            if applied_special:
                failures.append(
                    f"target_conclusion_mismatch(special_case_application_of_parameterized_source({p_target}))"  # noqa: E501
                )


def _audit_conclusion(p_decl, s_decl, source_prop_decl, proof_scope, failures):
    p_target = re.sub(r"\s+", " ", p_decl.target_type).strip()
    s_target = re.sub(r"\s+", " ", s_decl.target_type).strip()

    # Strip universes for comparison
    p_clean = re.sub(r"\.\{[^}]+\}", "", p_target).strip()
    s_clean = re.sub(r"\.\{[^}]+\}", "", s_target).strip()
    # Skip ∀/forall binders so the conclusion head is the post-quantifier
    # constant (`∀ n, W n` concludes `W`, not `∀`).
    p_body = p_clean
    while True:
        m_q = re.match(r"^(?:∀|forall)\s", p_body.strip())
        if not m_q:
            break
        # drop one quantifier prefix up to the body after the last comma
        # at depth 0 or after `=>`/`→`
        rest = p_body.strip()[m_q.end():]
        depth = 0
        cut = None
        for i, ch in enumerate(rest):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0 and ch in (",",) and i > 0:
                # prefer the comma that ends the binder telescope
                cut = i + 1
            elif depth == 0 and rest[i:i+1] in ("→",) or rest[i:i+2] == "->":
                cut = i + 1
                break
        if cut is None:
            break
        p_body = rest[cut:].strip()
    p_term = p_body.lstrip("({[").split()[0] if p_body else ""
    p_base = p_term.split(".")[-1] if p_term else ""
    s_base = s_decl.short_name or source_prop_decl.split(".")[-1]

    if proof_scope == "COUNTEREXAMPLE":
        # B01: a bare disjunction with True is never a counterexample.
        def _is_trivially_true_ce(expr: str) -> bool:
            e = re.sub(r"\s+", " ", expr).strip()
            if re.search(r"(^|\s)(True|true|⊤)(\s|$)", e) and ("∨" in e or re.search(r"\bOr\b", e)):
                return True
            if e in {"True", "true", "⊤"}:
                return True
            return False

        if _is_trivially_true_ce(p_target):
            failures.append(f"target_conclusion_mismatch({p_target} is trivially true, not a counterexample)")
        elif s_decl.short_name not in p_target and s_decl.name not in p_target:
            failures.append(f"target_conclusion_mismatch({p_target} does not negate {s_decl.short_name})")
        elif not any(kw in p_target for kw in ("¬", "Not", "False")):
            failures.append(f"target_conclusion_mismatch({p_target} is not a negation/refutation)")
        elif "∨" in p_target or re.search(r"\bOr\b", p_target):
            # Disjunctive CE must still negate the full source, not weaken it.
            if "True" in p_target or "⊤" in p_target or "true" in p_target:
                failures.append(f"target_conclusion_mismatch({p_target} weakens the source via trivial disjunct)")
    else:
        # Check top level arrow (unapplied implication: P -> Q when expecting Q)
        has_top_arrow = False
        depth = 0
        for ch in p_target:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0 and ch == "→":
                has_top_arrow = True
                break
        if "↔" in p_target:
            has_top_arrow = False

        def _is_trivial_true(expr: str) -> bool:
            e = re.sub(r"\s+", " ", expr).strip()
            return e in {"True", "true", "⊤"} or bool(re.fullmatch(r"(True|true|⊤)\s*(∧|/\|\\|And)?\s*(True|true|⊤)", e))

        def _has_disjunctive_weakening(expr: str, expected: str) -> bool:
            if ("∨" in expected or re.search(r"\bOr\b", expected)):
                return False
            return bool(("∨" in expr) or re.search(r"\bOr\b", expr))

        def _has_conjunctive_padding(expr: str, expected: str) -> bool:
            """Any top-level conjunction is not an exact fill of a non-conjunction goal."""
            if expr == expected:
                return False
            if ("∧" in expected or re.search(r"\bAnd\b", expected)):
                return False
            return bool(("∧" in expr) or re.search(r"\bAnd\b", expr))

        if _has_disjunctive_weakening(p_target, s_target):
            failures.append(f"target_conclusion_mismatch({p_target} is a disjunction weakening of {s_decl.short_name})")
        elif _is_trivial_true(p_target) and not _is_trivial_true(s_target):
            failures.append(f"target_conclusion_mismatch({p_target} is trivially True, expected {s_decl.short_name})")
        elif has_top_arrow and "→" not in s_target and "->" not in s_target:
            failures.append(f"target_conclusion_mismatch({p_target} is an unapplied implication, expected {s_decl.short_name})")
        elif _has_conjunctive_padding(p_target, s_target):
            failures.append(f"target_conclusion_mismatch({p_target} pads {s_decl.short_name} and is not an exact fill)")
        else:
            # Strict identity: universe-stripped type equality, or the
            # conclusion head is exactly this source (FQDN or its short name
            # as an application head). Cross-namespace dotted short names and
            # shared namespace prefixes are NOT sufficient (T01/B01).
            source_fqdns = {x for x in (s_decl.name, source_prop_decl) if x}
            s_short = s_decl.short_name or (source_prop_decl.split(".")[-1] if source_prop_decl else "")
            matches_s = False
            if p_clean == s_clean:
                matches_s = True
            elif p_term in source_fqdns:
                matches_s = True
            elif any(
                sfq.endswith("." + p_term) or p_term.endswith("." + sfq)
                for sfq in source_fqdns
            ):
                # Qualified suffix of the same constant (e.g. Module.sourceL215).
                matches_s = True
            elif p_term == s_short and "." not in p_term:
                # Bare short head: application/refinement of this source constant.
                matches_s = True

            if not matches_s and p_decl.name != s_decl.name:
                failures.append(f"target_conclusion_mismatch({p_target} does not conclude {s_decl.short_name})")

        # B01 special-case-as-universal: when the source is a parameterized
        # Prop family (def/abbrev binders -> Prop), proving one ground
        # application (Source 0) is NOT a full AS_STATED proof of (forall n,
        # Source n).  A theorem whose own binders cover the source
        # parameters (`theorem uFull (n : Nat) : U n`) IS the full form and
        # must pass — matching only an `∀` character string is wrong.
        _audit_parameterized_source(p_decl, s_decl, proof_scope, p_target, failures)


def _audit_assumption_delta(p_decl, s_decl, proof_scope, failures, extra_assumptions,
                            source_assumptions, is_conditional_debt, is_circular):
    for sb in s_decl.binders:
        source_assumptions.append(f"{sb.names}: {sb.type_str}")

    source_types: Set[str] = set()
    for sb in s_decl.binders:
        source_types.add(re.sub(r"\s+", " ", sb.type_str).strip().lower())

    STANDARD_DOMAIN_TYPES = {
        "nat.prime p", "p.prime", "fact (nat.prime p)", "fact p.prime",
        "fact (p.prime)", "fact (nat.prime)",
        "3 < p", "p > 2", "p ≥ 3", "odd p", "ispgroup p g", "finite g",
        "fintype g", "group g", "type*", "type _", "type u", "type v"
    }

    # B01: Subsingleton / CommGroup / Fact are NOT free pass typeclasses.
    # Only structural domain classes may auto-match when absent from source;
    # mathematical-strengthening classes must appear in the source binders.
    ALLOWED_BASIC_TYPECLASSES = {
        "group", "addgroup", "fintype", "finite",
        "decidable", "decidableeq", "decidablepred", "decidablerel",
        "inhabited", "nonempty", "ispgroup"
    }
    FORBIDDEN_EXTRA_TYPECLASSES = {
        "subsingleton", "commgroup", "addcommgroup", "isregular",
        "regularpoweridentity", "fact"
    }

    for pb in p_decl.binders:
        norm_type = re.sub(r"\s+", " ", pb.type_str).strip().lower()

        # Handle typeclasses explicitly (B02: Do NOT skip Fact or load-bearing classes)
        if pb.is_typeclass:
            m_fact = re.match(r"^fact\s*\((.+)\)$|^fact\s+([a-z0-9_.]+)$", norm_type)
            if m_fact:
                inner_fact = re.sub(r"\s+", " ", (m_fact.group(1) or m_fact.group(2))).strip().lower()
                # Check if standard prime or domain hypothesis
                if any(inner_fact == d or inner_fact.startswith(d) for d in ("nat.prime", "p.prime", "3 < p", "p > 2", "p ≥ 3", "odd p")):
                    continue
                if inner_fact in source_types or norm_type in source_types:
                    continue
                extra_assumptions.append(pb.raw)
                if any(re.search(pat, inner_fact, re.IGNORECASE) for pat in LOAD_BEARING_TYPE_PATTERNS):
                    is_conditional_debt = True
                    failures.append(f"load_bearing_fact_hypothesis({pb.raw})")
                else:
                    # Unauthorized Fact proposition (e.g. [Fact SourceGoal])
                    failures.append(f"unauthorized_typeclass_hypothesis({pb.raw})")
                continue
            else:
                tc_head = re.split(r"[\s.(]", norm_type.lstrip("({["))[0]
                if tc_head in FORBIDDEN_EXTRA_TYPECLASSES and norm_type not in source_types:
                    extra_assumptions.append(pb.raw)
                    failures.append(f"forbidden_extra_typeclass({pb.raw})")
                    continue
                if tc_head in ALLOWED_BASIC_TYPECLASSES or norm_type in source_types:
                    continue
                extra_assumptions.append(pb.raw)
                if any(re.search(pat, norm_type, re.IGNORECASE) for pat in LOAD_BEARING_TYPE_PATTERNS):
                    is_conditional_debt = True
                    failures.append(f"load_bearing_typeclass({pb.raw})")
                else:
                    failures.append(f"extra_unauthorized_typeclass({pb.raw})")
                continue

        # Regular binders: matched strictly by normalized type, NEVER by variable name!
        matched = False
        if norm_type in source_types:
            matched = True
        if not matched and (proof_scope in ("APPLICATION_DOMAIN", "COUNTEREXAMPLE")) and (
            any(d in norm_type for d in STANDARD_DOMAIN_TYPES)
            or (s_decl and norm_type in s_decl.target_type.lower())
        ):
            matched = True

        if not matched:
            extra_assumptions.append(pb.raw)
            s_short_name = s_decl.short_name.lower() if s_decl else ""
            s_full_name = s_decl.name.lower() if s_decl else ""
            if (s_short_name and (re.search(rf"\b{re.escape(s_short_name)}\b", norm_type) or norm_type.startswith(s_short_name))) or (s_full_name and s_full_name in norm_type):
                is_circular = True
                failures.append(f"circular_hypothesis_equals_target({pb.raw})")
            elif any(re.search(pat, norm_type, re.IGNORECASE) for pat in LOAD_BEARING_TYPE_PATTERNS):
                is_conditional_debt = True
                failures.append(f"load_bearing_hypothesis({pb.raw})")
            elif pb.is_hypothesis:
                failures.append(f"extra_unauthorized_hypothesis({pb.raw})")
            elif proof_scope not in ("APPLICATION_DOMAIN", "COUNTEREXAMPLE"):
                failures.append(f"extra_unauthorized_hypothesis({pb.raw})")
    return is_conditional_debt, is_circular


def _signature_result(self_ref, is_conditional_debt, is_circular, proof_scope,
                      failures, extra_assumptions, source_assumptions,
                      proof_assumptions, p_decl, s_decl):
    if self_ref:
        # B01: source==proof never auto-satisfies a source-faithful terminal check.
        determined_status = ProofTerminalStatus.PARTIAL_PROOF.value
        verdict = "REJECTED_SELF_REFERENTIAL"
        is_terminal = False
    elif is_circular or is_conditional_debt:
        determined_status = ProofTerminalStatus.CONDITIONAL_REDUCTION.value
        verdict = "REJECTED_CONDITIONAL_DEBT"
        is_terminal = False
    elif failures:
        determined_status = ProofTerminalStatus.PARTIAL_PROOF.value
        verdict = "REJECTED_GATES_FAILED"
        is_terminal = False
    else:
        if proof_scope == "APPLICATION_DOMAIN":
            determined_status = ProofTerminalStatus.APPLICATION_DOMAIN_PROOF_FULL.value
            verdict = "PASS_APPLICATION_DOMAIN"
            is_terminal = True
        elif proof_scope == "CORRECTED_SOURCE":
            determined_status = ProofTerminalStatus.CORRECTED_SOURCE_PROOF_FULL.value
            verdict = "PASS_CORRECTED_SOURCE"
            is_terminal = True
        elif proof_scope == "COUNTEREXAMPLE":
            determined_status = ProofTerminalStatus.SOURCE_REFUTED_WITH_KERNEL_CE.value
            verdict = "PASS_KERNEL_CE_REFUTED"
            is_terminal = True
        else:
            determined_status = ProofTerminalStatus.SOURCE_PROOF_FULL.value
            verdict = "PASS_SOURCE_FULL"
            is_terminal = True

    return {
        "verdict": verdict,
        "determined_status": determined_status,
        "is_terminal": is_terminal,
        "failures": failures,
        "extra_assumptions": extra_assumptions,
        "source_assumptions": source_assumptions,
        "proof_assumptions": proof_assumptions,
        "p_decl": p_decl,
        "s_decl": s_decl,
    }


def audit_declaration_signature(
    source_prop_decl: str,
    proof_decl: str,
    proof_scope: str = "AS_STATED",
    notes: str = "",
    index: Optional[LeanEnvironmentIndex] = None,
) -> Dict[str, Any]:
    """Audit proof_decl against source_prop_decl for load-bearing debt & circularity."""
    if index is None:
        index = source_index.GLOBAL_LEAN_INDEX
    index.index_repo()

    if isinstance(proof_decl, (list, tuple)):
        proof_decl = proof_decl[0] if proof_decl else ""
    if isinstance(source_prop_decl, (list, tuple)):
        source_prop_decl = source_prop_decl[0] if source_prop_decl else ""

    p_decl = index.find_declaration(proof_decl)
    s_decl = index.find_declaration(source_prop_decl) if source_prop_decl else None

    # B01 / self-referential contract: source == proof can never auto-satisfy
    # a source-faithful terminal check.  Definition-interface locks are the
    # only allowed non-proof use of a same-name pair and must not be marked
    # SOURCE/APPLICATION/CORRECTED/REFUTED proof-full.
    SELF_REF_TERMINAL_BAN = {
        ProofTerminalStatus.SOURCE_PROOF_FULL.value,
        ProofTerminalStatus.APPLICATION_DOMAIN_PROOF_FULL.value,
        ProofTerminalStatus.CORRECTED_SOURCE_PROOF_FULL.value,
        ProofTerminalStatus.SOURCE_REFUTED_WITH_KERNEL_CE.value,
        ProofTerminalStatus.COVERING_PARAMETER_PROOF_FULL.value,
    }

    src_name = (source_prop_decl or "").strip()
    prf_name = (proof_decl or "").strip()
    same_name = bool(src_name) and src_name == prf_name
    same_resolved = bool(p_decl and s_decl and p_decl.name == s_decl.name)
    self_ref = same_name or same_resolved

    failures: List[str] = []
    extra_assumptions: List[str] = []
    source_assumptions: List[str] = []
    proof_assumptions: List[str] = []
    is_conditional_debt = False
    is_circular = False
    if self_ref:
        failures.append(f"self_referential_contract(source==proof:{prf_name})")

    # 1. Name Disqualification Check
    for pat in DISQUALIFIED_NAME_PATTERNS:
        if re.search(pat, proof_decl):
            is_conditional_debt = True
            failures.append(f"name_matches_disqualified_pattern({pat})")

    # If declaration itself is a custom axiom or opaque
    if p_decl and p_decl.kind in ("axiom", "opaque"):
        is_conditional_debt = True
        failures.append(f"proof_decl_is_custom_{p_decl.kind}({p_decl.name})")

    # If declaration cannot be located in source tree
    if not p_decl:
        if any(kw in proof_decl for kw in ("_of_debt", "Debt", "Gap")):
            is_conditional_debt = True
            failures.append("proof_decl_missing_and_named_debt")
        else:
            failures.append(f"proof_decl_not_found_in_codebase({proof_decl})")
        return {
            "verdict": "REJECTED",
            "determined_status": ProofTerminalStatus.CONDITIONAL_REDUCTION.value if is_conditional_debt else ProofTerminalStatus.PARTIAL_PROOF.value,
            "is_terminal": False,
            "failures": failures,
            "extra_assumptions": ["DECLARATION_NOT_FOUND"],
            "source_assumptions": [],
            "proof_assumptions": [],
            "p_decl": None,
            "s_decl": s_decl,
        }

    # 2. Check binders of proof_decl for Debt / Gap / Oracle / Classification
    is_conditional_debt, is_circular = _audit_proof_assumptions(
        p_decl, s_decl, failures, extra_assumptions, proof_assumptions,
        is_conditional_debt, is_circular)

    # 4. Check target conclusion alignment (B01: strict contract, no substring false positives)
    if s_decl:
        _audit_conclusion(p_decl, s_decl, source_prop_decl, proof_scope, failures)

    # 5. Compare with source_prop_decl binders (Assumption Delta & B02: Fact / typeclass checking)
    if s_decl:
        is_conditional_debt, is_circular = _audit_assumption_delta(
            p_decl, s_decl, proof_scope, failures, extra_assumptions,
            source_assumptions, is_conditional_debt, is_circular)

    # 6. Check body for sorry/admit
    if p_decl.has_sorry:
        failures.append("contains_sorry_or_admit")

    # Determine machine status
    return _signature_result(
        self_ref, is_conditional_debt, is_circular, proof_scope, failures,
        extra_assumptions, source_assumptions, proof_assumptions, p_decl, s_decl)
