"""Scope checks for R14 explicit-setup leaves; never scheduling authority.

Callers obtain card from the real task row and independently verify Main commit,
lease/owner, frozen manifest, budget and single-Lake gates. Workers still submit
only kind and target. The recipe selector describes the fixed execution path;
it does not authorize that path or validate a caller-supplied command.

The old source/aggregate/certificate guard is reused as LEAN_FILE because this
recipe invokes the Lean frontend directly. Its Lake scheduler restriction alone
does not describe this execution. Actual argv is separately checked against the
current canonical explicit profile, so lake build is never an execution option.
"""
from __future__ import annotations
from self0_execution_contract import _self0_command
from p02_four_parent_runner_r12121 import _self0_api
from build_task_scope import (
    RECIPE, CertificationScopeError, _scope_need as _need, selected_recipe, task_context,
)

import json
from pathlib import Path

import build_input_manifest as inputs
import certification_task_contract as tasks
import full_build_guard_r12 as guard
import leaf_command_profile as commands












def _leaf(card, kind, target, recipe):
    parsed = tasks.parse_task(card)
    expected = (commands.RECOMPILE_SCHEMA
        if parsed["input_binding"]["schema"] == inputs.RECOMPILE_TASK_SCHEMA else RECIPE)
    _need(type(recipe) is str and recipe == expected, "EXPLICIT_RECIPE_REQUIRED")
    _need(parsed["kind"] == "LEAF" and (kind, target) ==
          (parsed["build_kind"], parsed["build_target"]), "EXACT_LEAF_SUBJECT")
    return parsed


def _source_current(root, parsed):
    source = parsed["source"]
    observed, _raw = commands._read_file(
        Path(root).resolve() / source["path"], limit=inputs.MAX_SOURCE_BYTES)
    _need(observed["sha256"] == source["sha256"], "TASK_SOURCE_PIN_CHANGED")


def _refusal(exc):
    return guard.refused(str(exc))


def intent_reason(root, kind, target, *, card=None, recipe=None):
    """Classify an internal intent; this result is not native permission."""
    if card is None and recipe is None:
        return guard.intent_reason(root, kind, target)
    try:
        selected = selected_recipe(card)
        if selected is None and recipe is None:
            return guard.intent_reason(root, kind, target)
        parsed = _leaf(card, kind, target, recipe)
        _source_current(root, parsed)
        return guard.intent_reason(root, "LEAN_FILE", parsed["source"]["path"])
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return _refusal(exc)


def intent_command_reason(root, command, *, card, recipe):
    """Validate the canonical stored intent, never an actual launcher argv."""
    try:
        parsed = tasks.parse_task(card)
        _need(type(command) is list and command ==
              ["lake", "build", parsed["build_target"]], "CANONICAL_INTENT_COMMAND")
        parsed = _leaf(card, "LAKE_MODULE", parsed["build_target"], recipe)
        _source_current(root, parsed)
        return guard.intent_reason(root, "LEAN_FILE", parsed["source"]["path"])
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return _refusal(exc)


def command_reason(root, command, *, card, profile, build_id):
    """Validate the actual one-source frontend argv before native launch.

    Current byte checks are mandatory. Historical structural profile validation
    is deliberately not exposed as an execution-mode option here.
    """
    try:
        current = commands.validate_leaf_command_profile(root, profile, current=True)
        parsed = _leaf(card, current["build_kind"], current["target"], current["schema"])
        _need(current["build_id"] == build_id, "EXACT_BUILD_ID")
        _need({key: current["source"][key] for key in ("path", "sha256")} == parsed["source"],
              "SOURCE_TASK_BINDING")
        _need(current["setup"] == parsed["input_binding"]["setup"], "SETUP_TASK_BINDING")
        _need(current.get("publication_policy") == parsed["input_binding"].get("publication_policy"),
              "PUBLICATION_TASK_BINDING")
        _need(type(command) is list and command == current["actual_command"], "ACTUAL_COMMAND")
        return guard.intent_reason(root, "LEAN_FILE", parsed["source"]["path"])
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return _refusal(exc)

def scoped_command_reason(root, argv, *, card=None, recipe=None):
    if card is not None or recipe is not None:
        return intent_command_reason(root, list(argv), card=card, recipe=recipe)
    if _self0_command(argv):
        return _self0_api(root).command_reason(root, list(argv))
    return guard.command_reason(root, list(argv))
