"""Finite canonical build intent and resource axes, without dispatch.

The current full-project/aggregate refusal is part of the pure command grammar.
Historical recorded parsing remains explicit and never grants execution rights.
This module does not read assets, launch programs or import Main/the runner.
"""
from __future__ import annotations

import re
from typing import Any

from core import BUILD_INTENT_KINDS, BUILD_POLICY_VERSION
import fresh_full_tree as tree
import generation_recovery as recovery
from fresh_artifact import FRESH_KIND, FRESH_TAG
from basis_inventory import REPLAY_KIND, REPLAY_TAG
from self0_execution_contract import _SELF0_TARGET, _SELF0_TAG

ERROR = "FULL_BUILD_FORBIDDEN_R12"

ROOTS = ("FinitePGroups", "FinitePGroups.Audit.FullCertification", "Audit.FullCertification")

FULL_INTENTS = {"LAKE_PROJECT_CHECK", "LAKE_FRESH_BASELINE", "LAKE_GENERATION_RECOVERY"}

FULL_REPLAY = "R9_ARCH2_FULL_ENVIRONMENT_V1"

EXTERNAL_REPLAY = "R9_ARCH2_EXTERNAL_CAUSAL_PRODUCTION_V1"

ROOT_KEYS = {n.casefold() for n in ROOTS}

def refused(detail):
    return ERROR + ":" + detail

def static_intent_reason(kind, target):
    if kind in FULL_INTENTS:
        return refused(kind)
    if kind in {"LEAN_FILE", "LEAN_FRESH_ARTIFACT", "LAKE_MODULE"}:
        name = target.replace("\\", "/").removesuffix(".lean").replace("/", ".")
        if name.casefold() in ROOT_KEYS:
            return refused("AGGREGATE:" + name)
    if kind == "BASIS_REPLAY" and target == FULL_REPLAY:
        return refused("FULL_REPLAY")
    return ""

_NATIVE_MODULE_RE = re.compile(r"FinitePGroups\.FrontierR4\.[A-Z][A-Za-z0-9_]{1,95}")

_NATIVE_LEGACY_FRESH = "FinitePGroups/FrontierR4/KernelProjectionRank.lean"

def native_candidate(target):
    if type(target) is not str or target == _NATIVE_LEGACY_FRESH or not target.endswith(".lean"):
        return False
    module=target[:-5].replace("/",".")
    return (target==module.replace(".","/")+".lean" and _NATIVE_MODULE_RE.fullmatch(module) is not None)

_DIRECT_LEAF_TAG = "SCOPED_NATIVE_LEAF_V1"

def _direct_leaf_target(kind, target):
    return kind == "LEAN_FRESH_ARTIFACT" and native_candidate(target)

def build_intent_to_command(build_kind: str, validated_target: str) -> list[str]:
    reason = static_intent_reason(str(build_kind).strip().upper(), validated_target)
    if reason:
        raise ValueError(reason)
    return _recorded_intent_command(build_kind, validated_target)

def _recorded_intent_command(build_kind: str, validated_target: str) -> list[str]:
    """Map the finite intent vocabulary to the only broker commands allowed."""
    kind = str(build_kind or "").strip().upper()
    target = str(validated_target or "").strip()
    if kind == "LEAN_FILE":
        if not target:
            raise ValueError("LEAN_FILE_TARGET_REQUIRED")
        return ["lake", "env", "lean", target.replace("\\", "/")]
    if kind == "LAKE_MODULE":
        if not target:
            raise ValueError("LAKE_MODULE_TARGET_REQUIRED")
        return ["lake", "build", target]
    if kind == "LAKE_PROJECT_CHECK" and not target:
        return ["lake", "build"]
    if kind == recovery.RECOVERY_KIND and recovery.is_recovery_target(target):
        return [recovery.RECOVERY_TAG, target]
    if kind == tree.TREE_KIND and target == tree.TREE_TARGET:
        return [tree.TREE_TAG, tree.TREE_TARGET]
    if kind == "LEAN_FRESH_ARTIFACT" and target == _SELF0_TARGET:
        return [_SELF0_TAG, target]
    if _direct_leaf_target(kind, target):
        return [_DIRECT_LEAF_TAG, target]
    if kind == FRESH_KIND and target:
        return [FRESH_TAG, target]
    if kind == REPLAY_KIND and target:
        return [REPLAY_TAG, target]
    raise ValueError("BUILD_INTENT_NOT_CANONICAL")

ROOT_MODULE_TARGETS = frozenset({
    "FinitePGroups",
    "FinitePGroups.Audit.FullCertification",
    "Audit.FullCertification",
})

VERIFICATION_SCOPES = frozenset({
    "NO_LEAN",
    "FILE_WITH_FRESH_IMPORTS",
    "MODULE",
    "IMPACTED_DOWNSTREAM",
    "CORE_REGRESSION",
    "CERTIFICATION_CLOSURE",
    "RELEASE",
})

RESOURCE_CLASSES = frozenset({"LIGHT", "HEAVY", "EXCLUSIVE"})

LEGACY_BUILD_CLASSES = frozenset({"B0", "B1", "B2", "B3"})

def build_policy(intent: dict[str, Any] | str, validated_target: str = "") -> dict[str, Any]:
    policy = _recorded_build_policy(intent, validated_target)
    reason = static_intent_reason(policy["build_kind"], policy["validated_target"])
    if reason:
        raise ValueError(reason)
    return policy

def _recorded_build_policy(intent: dict[str, Any] | str, validated_target: str = "") -> dict[str, Any]:
    """Classify a validated intent into Main-owned resource and execution policy.

    Worker metadata is intentionally absent from this function's contract.  A
    worker can request a Lean file or module, but only Main can turn that
    request into a resource class, scheduling mode, and executable template.
    ``LAKE_PROJECT_CHECK`` is retained for Main-only callers; the worker-facing
    ``REQUEST_PROJECT_VALIDATION`` value is request-only and never reaches this
    builder.
    """
    if isinstance(intent, dict):
        kind = str(intent.get("build_kind") or intent.get("kind") or "").strip().upper()
        target = str(intent.get("validated_target") or intent.get("target") or "").strip()
    else:
        kind = str(intent or "").strip().upper()
        target = str(validated_target or "").strip()
    if kind == "REQUEST_PROJECT_VALIDATION":
        raise ValueError("PROJECT_VALIDATION_REQUEST_ONLY")
    if kind not in BUILD_INTENT_KINDS:
        raise ValueError("BUILD_INTENT_NOT_ALLOWLISTED")
    command = _recorded_intent_command(kind, target)

    # Check if target is actually a root/certification wide target (A06/T05)
    is_root_target = (kind in {"LAKE_PROJECT_CHECK", tree.TREE_KIND, recovery.RECOVERY_KIND}) or (target in ROOT_MODULE_TARGETS)

    if is_root_target:
        resource_class = "B3"
        resource_tier = "EXCLUSIVE"
        exclusive = True
        scheduling_policy = ("MAIN_EXCLUSIVE_GENERATION_RECOVERY" if kind == recovery.RECOVERY_KIND else
                             "MAIN_EXCLUSIVE_FRESH_LOCAL_TREE" if kind == tree.TREE_KIND else
                             "MAIN_EXCLUSIVE_FULL_PROJECT")
        verification_scope = "CERTIFICATION_CLOSURE" if "FullCertification" in target else "RELEASE"
    elif _direct_leaf_target(kind, target):
        resource_class, resource_tier = "B2", "HEAVY"
        exclusive, verification_scope = False, "MODULE"
        scheduling_policy = "MAIN_SINGLE_NATIVE_LEAF"
    elif kind in {"LAKE_MODULE", REPLAY_KIND}:
        resource_class = "B2"
        resource_tier = "HEAVY"
        exclusive = False
        scheduling_policy = "MAIN_BASIS_REPLAY_HEAVY" if kind == REPLAY_KIND else "MAIN_MODULE_CLUSTER_HEAVY"
        verification_scope = "MODULE"
    else:
        resource_class = "B1"
        resource_tier = "LIGHT"
        exclusive = False
        scheduling_policy = "MAIN_FRESH_ARTIFACT_RECIPE" if kind == FRESH_KIND else "MAIN_LIGHT_VALIDATION"
        verification_scope = "FILE_WITH_FRESH_IMPORTS"

    # Optional Main-only scope refinement via intent metadata (never worker-forced).
    requested_scope = ""
    if isinstance(intent, dict):
        requested_scope = str(intent.get("verification_scope") or "").strip().upper()
    if requested_scope in {"CORE_REGRESSION", "IMPACTED_DOWNSTREAM", "NO_LEAN"}:
        # Only allow narrowing/widening within non-root jobs; roots stay RELEASE/CERT.
        if not is_root_target and requested_scope != "NO_LEAN":
            verification_scope = requested_scope
        if requested_scope == "NO_LEAN" and not is_root_target:
            verification_scope = "NO_LEAN"
            resource_class = "B0"
            resource_tier = "LIGHT"

    assert verification_scope in VERIFICATION_SCOPES
    assert resource_tier in RESOURCE_CLASSES

    return {
        "policy_version": BUILD_POLICY_VERSION,
        "build_kind": kind,
        "validated_target": target,
        "resource_class": resource_class,
        "resource_tier": resource_tier,
        "verification_scope": verification_scope,
        # Keep the legacy DB column as a compatibility projection; its value
        # is now always produced here for new canonical jobs.
        "build_class": resource_class,
        "command": command,
        "exclusive": exclusive,
        "scheduling_policy": scheduling_policy,
    }


def ordinary_monitored(row):
    kind = row["build_kind"]
    return kind in {"LEAN_FILE", "LAKE_MODULE"} or (kind == "LEAN_FRESH_ARTIFACT" and
                                                    native_candidate(row["validated_target"]))


NATIVE_PILOT = "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean"

NATIVE_DERIVED = frozenset({
    "FinitePGroups/FrontierR4/PGroupSelfPositiveRealizer.lean",
    "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionConsumer.lean",
    "FinitePGroups/FrontierR4/PGroupCenterOutsideFrattini.lean",
})
