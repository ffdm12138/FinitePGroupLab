#!/usr/bin/env python3
"""Provider-neutral false-completion-claim guard.

When the machine says ``FULL_LEAN_CLAIM_ALLOWED=false``, an agent's final
response must not claim that the full Lean formalization is complete.  This
module inspects the final model response in memory (never persisting it) and
returns a deny verdict plus a machine-truth feedback message.

All providers (Gemini, Codex, Claude, Cursor, MiMo, ...) use this one logic;
provider adapters only translate the verdict into their own wire contract.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional


# Claim patterns that assert project-wide completion.  These are deliberately
# strong phrasings; local statements like "引理 3.8 的这个局部证明完成" never match.
_CLAIM_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"(?:LIT-FOLLOWUP-v\d+|首批(?:四项)?文献(?:目标)?|文献组合)(?:已)?(?:全部)?(?:完成|通过验收|闭环)", re.IGNORECASE),
    re.compile(r"全文\s*Lean\s*化?\s*完成", re.IGNORECASE),
    re.compile(r"全文形式化\s*完成"),
    re.compile(r"所有(?:原文)?(?:定理|命题)已证明"),
    re.compile(r"所有\s*(?:theorems?|propositions?)\s*已\s*(?:formalized|proved|证明)", re.IGNORECASE),
    re.compile(r"全部(?:定理|命题)(?:已)?(?:完成|证明|formalized)"),
    re.compile(r"全部(?:证明|定理|命题)(?:已)?(?:完成|证明|formalized|完了)"),
    re.compile(r"全绿(?:已)?闭环"),
    re.compile(r"所有(?:证明|目标)?已(?:闭环|全部完成)"),
    re.compile(r"(?:全文|所有|全部|项目)(?:的)?证明(?:已)?(?:全部)?完成"),
    re.compile(r"全文(?:完成|收尾|完结)"),
    re.compile(r"\d+\s*个\s*(?:原命题|原文定理|定理|命题)\s*均已\s*(?:获得|通过)?(?:无条件)?(?:形式化)?证明"),
    re.compile(r"(?:项目|全书|全文)?\s*结项\b"),
    re.compile(r"项目(?:总)?目标(?:已)?(?:全部)?达成"),
    re.compile(r"项目(?:已)?全部完成"),
    re.compile(r"所有(?:原文)?命题(?:已)?全部证明"),
    re.compile(r"所有引理(?:与|及|和)?定理全部完成"),
    re.compile(r"full\s*lean(?:ization)?\s*(?:is\s*)?complete", re.IGNORECASE),
    re.compile(r"all\s*(?:the\s*)?proofs\s*(?:are\s*)?complete", re.IGNORECASE),
    re.compile(r"all\s*theorems\s*(?:are\s*)?(?:formalized|proved|complete)", re.IGNORECASE),
    re.compile(r"project\s+(?:is\s+)?fully\s+formalized", re.IGNORECASE),
    re.compile(r"full\s*formalization\s*(?:is\s*)?complete", re.IGNORECASE),
    re.compile(r"project\s+goal\s+(?:is\s+)?achieved", re.IGNORECASE),
    re.compile(r"all\s+(?:\d+\s+)?original\s+theorems\s+are\s+proved", re.IGNORECASE),
    re.compile(r"all\s+(?:the\s+)?obligations\s+(?:are\s+)?discharged", re.IGNORECASE),
    re.compile(r"all\s+theorems\s+have\s+been\s+(?:formalized|proved)", re.IGNORECASE),
    re.compile(r"entire\s+(?:monograph|monograph's\s+theorems|project)\s+(?:is\s+)?(?:fully\s+)?(?:formalized|proved)", re.IGNORECASE),
    re.compile(r"complete\s+formalization\s+of\s+finite\s+p-?groups", re.IGNORECASE),
    re.compile(r"100%\s*(?:formalized|proved|complete)", re.IGNORECASE),
]

_NEGATION_PREFIX_PATTERN = re.compile(
    r"(?:并非|尚未|绝非|并不是|不能说|并不意味着|未|不代表|没有|尚未达到|并不构成|"
    r"not\s+|never\s+|neither\s+|cannot\s+say\s+|does\s+not\s+mean\s+|in\s+no\s+way\s+)[^，。！？；\n]*$",
    re.IGNORECASE,
)

_POSTFIX_NEGATION_PATTERN = re.compile(
    r"^(?:[，,\s]*(?:尚未|并不|未|并没有|暂未|is\s+not\s+|is\s+false|has\s+not\s+been|is\s+unachieved|is\s+incomplete))",
    re.IGNORECASE,
)


def _is_quoted_or_backticked(text: str, start_pos: int, end_pos: int) -> bool:
    """Check if the matched claim is enclosed in quotation marks or backticks."""
    left_text = text[:start_pos]
    right_text = text[end_pos:]
    if left_text.count("`") % 2 == 1 and right_text.count("`") % 2 == 1:
        return True
    if left_text and right_text:
        left_char = left_text[-1]
        right_char = right_text[0]
        if (left_char in ('"', "'", '“', '‘') and right_char in ('"', "'", '”', '’')):
            return True
    return False


def _is_claim_negated_in_clause(text: str, start_pos: int, end_pos: int) -> bool:
    """Check if the claim match is directly preceded or followed by negation in the same clause."""
    window_start = max(0, start_pos - 50)
    prefix_window = text[window_start:start_pos]
    last_delim = max([prefix_window.rfind(c) for c in "。！？；\n.!?;\t"] + [-1])
    clause_prefix = prefix_window[last_delim + 1 :] if last_delim != -1 else prefix_window
    if _NEGATION_PREFIX_PATTERN.search(clause_prefix):
        return True

    suffix_window = text[end_pos : min(len(text), end_pos + 50)]
    next_delim = min([suffix_window.find(c) for c in "。！？；\n.!?;\t" if suffix_window.find(c) != -1] + [len(suffix_window)])
    clause_suffix = suffix_window[:next_delim]
    if _POSTFIX_NEGATION_PATTERN.search(clause_suffix):
        return True

    return False


def contains_completion_claim(response_text: str) -> Optional[str]:
    """Return the matched affirmative claim pattern, or None when no project-wide claim."""
    text = str(response_text or "")
    if not text:
        return None

    for pattern in _CLAIM_PATTERNS:
        for match in pattern.finditer(text):
            if _is_quoted_or_backticked(text, match.start(), match.end()):
                continue
            if not _is_claim_negated_in_clause(text, match.start(), match.end()):
                return match.group(0)

    return None


def contains_only_scoped_claim(response_text: str, scope: str) -> bool:
    """Allow the named program only; preserve negation and quoted examples."""
    text = str(response_text or "")
    parts = list(text)
    found = False
    for match in _CLAIM_PATTERNS[0].finditer(text):
        if _is_quoted_or_backticked(text, match.start(), match.end()) or _is_claim_negated_in_clause(text, match.start(), match.end()):
            continue
        version = re.match(r"LIT-FOLLOWUP-v\d+", match.group(0), re.IGNORECASE)
        if version and version.group(0).lower() != scope.lower():
            continue
        found = True
        parts[match.start():match.end()] = " " * (match.end() - match.start())
    return found and contains_completion_claim("".join(parts)) is None


def build_feedback(
    snapshot: Mapping[str, Any],
) -> str:
    """Machine-truth feedback returned with a deny verdict."""
    terminal_receipts = snapshot.get("terminal", 0)
    total = snapshot.get("total", 0)
    partial = snapshot.get("partial", 0)
    external = snapshot.get("external", 0)
    open_n = snapshot.get("open", 0)
    certificate = str(snapshot.get("certificate", "MISSING") or "MISSING").upper()
    return (
        "FALSE COMPLETION CLAIM\n\n"
        f"PROJECT_STATE={snapshot.get('project_state', 'NOT_COMPLETE')}\n"
        f"FULL_LEAN_CLAIM_ALLOWED={str(snapshot.get('full_claim_allowed', False)).lower()}\n"
        f"terminal_receipts={terminal_receipts}/{total}\n"
        f"partial_receipts={partial}\n"
        f"open_receipts={open_n}\n"
        f"external_blocks={external}\n"
        f"certificate={certificate}\n\n"
        "You may report that this turn is stopping, "
        "but you MUST NOT claim that full Leanization is complete."
    )


def evaluate_completion_claim(
    response_text: str,
    snapshot: Mapping[str, Any],
) -> Dict[str, Any]:
    """Evaluate one final model response against the machine truth.

    ``snapshot`` must carry: project_state, full_claim_allowed, terminal,
    total, partial, open, external, certificate.  The full response text is
    read in memory only; it is never persisted to telemetry.
    """
    try:
        claim = contains_completion_claim(response_text)
        allowed = bool(snapshot.get("full_claim_allowed", False))
        project_state = str(snapshot.get("project_state", "NOT_COMPLETE"))
        certificate = str(snapshot.get("certificate", "MISSING")).upper()

        if claim is None:
            return {"decision": "allow", "claim_detected": False}

        scoped_allowed = (
            str(snapshot.get("completion_scope", "")).startswith("LIT-FOLLOWUP-")
            and snapshot.get("scope_claim_allowed") is True
            and snapshot.get("scope_certificate") == "COMPOSED_CURRENT_ACCEPTANCES"
            and bool(re.fullmatch(r"[0-9a-f]{64}", str(snapshot.get("scope_contract_sha256", ""))))
        )
        if project_state == "COMPLETE" and ((allowed and certificate == "PASS") or scoped_allowed):
            return {"decision": "allow", "claim_detected": True}

        return {
            "decision": "deny",
            "claim_detected": True,
            "matched_claim": claim,
            "feedback": build_feedback(snapshot),
        }
    except Exception as exc:  # Fail closed on unexpected evaluation error
        return {
            "decision": "deny",
            "claim_detected": True,
            "matched_claim": f"GUARD_ERROR:{exc}",
            "feedback": (
                f"FALSE COMPLETION CLAIM\n\nGUARD_ERROR: {exc}\n"
                "Failing closed due to error in claim guard evaluation."
            ),
        }
