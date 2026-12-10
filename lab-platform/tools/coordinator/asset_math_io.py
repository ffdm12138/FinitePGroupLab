"""Current new-module production beside explicitly selected historical parents.

This read-only adapter issues no certificate and launches no native process.
A new local module must have its own official monitored LAKE_MODULE result.
Old local/package bytes retain their historical producer; a separate actual
empty-kernel replay pays only the required declaration closure.
"""
from __future__ import annotations
from basis_inventory import (
    CURRENT_LEAF_DESCRIPTOR_SCHEMA as DESCRIPTOR_SCHEMA,
    _current_leaf_need as need,
    current_leaf_selected as selected,
    current_leaf_reference as reference,
    current_leaf_descriptor as descriptor,
    current_leaf_source_inventory as source_inventory,
)
from contextlib import closing
from pathlib import Path
import hashlib
import os
import re
from types import ModuleType

from basis_inventory import BasisError, canonical_hash
import protected_math_records as math_records
import metadata_observer_inputs as capsule
import build_input_manifest as inputs
import leaf_compilation_evidence as publication
import fresh_full_tree as _historical_tree

import legacy_native_evidence as legacy_evidence
import build_records
import build_request_protocol as request_protocol
import owned_native_records as native_records
import lean_resource_lock as lean_lock
import build_intent_policy as intent

EVIDENCE_SCHEMA = "BASIS_CURRENT_LEAF_LINEAGE_EVIDENCE_V1"
ENV_SCHEMA = "BASIS_CURRENT_LEAF_LINEAGE_ENVIRONMENT_V1"
SNAPSHOT_SCHEMA = "BASIS_CURRENT_LEAF_MATHEMATICAL_SNAPSHOT_V1"
PARTS = ("olean", "olean.server", "olean.private")
ROOT_INPUTS = ("lean-toolchain", "lake-manifest.json", "lakefile.toml")






from native_task_evidence import _worker_scope, _prior_native_policy, prior_native






















def historical_parents(root, history, modules, old_scope):
    """Select these parents from the authenticated full result, not KPR's two-module hash."""
    tree = _historical_tree
    source_index = {x["module"]: x for x in history["inputs"]["sources"]}
    for module in old_scope:
        need(module in source_index, "OLD_PARENT_OUTSIDE_HISTORICAL_PRODUCER:" + module)
        old = source_index[module]
        actual = modules[module]
        current = math_records.stream_ref(root, root / actual["path"])
        need(old == {"module": module, **current}, "OLD_PARENT_SOURCE_CHANGED:" + module)
    if not old_scope:
        return {}, []
    selected = tree.observe_tree_outputs(root, history["locator"], old_scope)
    expected = {module: history["output"]["modules"][module] for module in old_scope}
    need(selected["errors"] == [] and selected["modules"] == expected,
         "ORIGINAL_PARENT_OUTPUT_GROUP_CHANGED")
    artifacts, reuse = {}, []
    for module in old_scope:
        refs = []
        for part in PARTS:
            old = expected[module]["outputs"][part]
            path = root / ".lake/build/lib/lean" / (module.replace(".", "/") + "." + part)
            if old["status"] == "ABSENT":
                need(old["binding"] is None and not os.path.lexists(path),
                     "OLD_PARENT_PART_PRESENCE_CHANGED:" + module + ":" + part)
                current = None
            else:
                need(old["status"] == "OBSERVED", "OLD_PARENT_PART_STATUS")
                math_records.check_ref(root, old["binding"])
                current = math_records.stream_ref(root, path)
                need(all(current[k] == old["binding"][k] for k in ("bytes", "sha256")),
                     "OLD_PARENT_ARTIFACT_BYTES_CHANGED:" + module + ":" + part)
                if part == "olean":
                    prior_native.require_historical_origin(root, module, current, old["binding"], history["locator"])
                refs.append(current)
            reuse.append({"module": module, "part": part, "historical": old["binding"],
                          "current": current})
        need(any(r["path"].endswith(".olean") for r in refs), "OLD_PARENT_OLEAN_REQUIRED")
        artifacts[module] = refs
    return artifacts, reuse


def current_local(root, contract, history):
    """Preserve the independent full-recipe current producer entry."""
    return _current_local(root, contract, history, production_origins=False)


def current_local_production_origins(root, contract, history):
    """Source/output provenance for the companion's separately checked closure.

    No certificate or full-recipe currentness is returned by this data stage.
    """
    return _current_local(root, contract, history, production_origins=True)


def _current_local(root, contract, history, *, production_origins):
    """Derive exact new/old local provenance; neither historical DONE nor presence suffices."""
    root = Path(root).resolve()
    desc = descriptor(contract)
    modules = source_inventory(root, contract)["modules"]
    scope = sorted(modules)
    roots_by_path = {r["path"]: r for r in history["inputs"]["files"]}
    roots = []
    for name in ROOT_INPUTS:
        need(name in roots_by_path, "HISTORICAL_ROOT_INPUT_MISSING:" + name)
        roots.append(math_records.check_ref(root, roots_by_path[name]))
    old_scope = sorted(set(scope) - set(desc["producer_modules"]))
    artifacts, reuse = historical_parents(root, history, modules, old_scope)
    current, engineering, subjects = {}, {}, {}
    for module, expected in sorted(desc["producer_modules"].items()):
        producer = (module_production_origin(root, module, expected) if production_origins
                    else module_producer(root, module, expected))
        before = producer["before"]
        item = modules[module]
        source = math_records.stream_ref(root, root / item["path"])
        if "producer_snapshot" in expected:
            if "certification_subject" in contract:
                subjects[module] = producer["subject"]
            profile = before["profile"]
            need(source == profile["source"], "NEW_SOURCE_RECORD_MISMATCH")
            need(sorted(producer["recorded_root_inputs"], key=lambda r:r["path"]) ==
                 sorted(roots, key=lambda r:r["path"]), "NEW_PRODUCER_ROOT_INPUT_MISMATCH")
            old_tools, new_tools = history["inputs"]["toolchain"], profile["toolchain"]
            need(new_tools["pinned"] == old_tools["pinned"], "NEW_PRODUCER_TOOLCHAIN_PIN_MISMATCH")
            # This actual frontend command executes these two pinned tools.
            # Older producer-only commands are not invented in its native record;
            # the independent ancestor replay binds its own complete tools.
            need(set(new_tools["tools"]) == {"lean", "lake"}, "EXPLICIT_PRODUCER_TOOL_SET")
            for name, new in new_tools["tools"].items():
                old = old_tools["tools"].get(name)
                need(old is not None and all(new[k] == old[k] for k in ("path", "sha256")),
                     "NEW_PRODUCER_TOOLCHAIN_MISMATCH:" + name)
            artifacts[module] = producer["artifacts"]
            current[module] = producer["summary"]
            engineering[module] = {"controller_inputs_current": None,
                "historical_main_interval_verified": True,
                "engineering_unpaid": producer["engineering_unpaid"]}
            continue
        need(source == before["source"], "NEW_SOURCE_RECORD_MISMATCH")
        need(sorted(before["configs"].values(), key=lambda r:r["path"]) ==
             sorted(roots, key=lambda r:r["path"]), "NEW_PRODUCER_ROOT_INPUT_MISMATCH")
        old_tools = history["inputs"]["toolchain"]
        need(before["toolchain"]["pinned"] == old_tools["pinned"], "NEW_PRODUCER_TOOLCHAIN_PIN_MISMATCH")
        for name, old in old_tools["tools"].items():
            new = before["toolchain"]["tools"].get(name)
            need(new is not None and all(new[k] == old[k] for k in ("path", "sha256")),
                 "NEW_PRODUCER_TOOLCHAIN_MISMATCH:" + name)
        artifacts[module] = producer["artifacts"]
        current[module] = producer["summary"]
        engineering[module] = {"controller_inputs_current": producer["controller_inputs_current"]}
    return {"scope": scope, "modules": modules, "artifacts": artifacts,
            "artifact_reuse": reuse, "root_inputs": roots, "current_producers": current,
            "historical_local_scope": old_scope, "engineering": engineering,
            **({"authenticated_subjects": subjects} if "certification_subject" in contract else {})}



from scoped_leaf_producer_r12 import module_producer, module_production_origin
