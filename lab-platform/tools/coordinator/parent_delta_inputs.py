"""Bound parent selection data for the existing ANCESTOR retained-input guard.

No certificate or paid boolean is accepted here. Main/current lineage must
independently authenticate the referenced parent through the public reader.
"""
from __future__ import annotations

from pathlib import Path
import build_input_manifest as inputs
import ancestor_query_contract as query

PHASE_SCHEMA = "LEAN_ANCESTOR_PARENT_DELTA_PHASE_V1"
SCOPE_SCHEMA = "CERTIFIED_PARENT_KERNEL_SCOPE_V1"
EVIDENCE_SCHEMA = "BOUNDED_PARENT_DELTA_EVIDENCE_V1"
SOURCE_PATH = "tools/coordinator/parent_delta_inputs.py"


def need(ok, reason):
    if not ok:
        raise ValueError("PARENT_DELTA_INPUTS:" + reason)


def main_ref(ref):
    inputs.reference(ref)
    path = inputs.relative(ref["path"])
    need(path.startswith("work/session/") and "/main/" in path
         and len(path.split("/main/", 1)[0].split("/")) == 3, "PROTECTED_MAIN_REFERENCE")
    return ref


def read_phase(root, value, q):
    need(q["schema"] == query.PARENT_DELTA_QUERY_SCHEMA, "EXPLICIT_DELTA_QUERY")
    raw = inputs.read_bound(root, main_ref(value["phase_context"]), limit=29999)
    phase = inputs.strict_json(raw)
    need(type(phase) is dict and set(phase) == {"schema", "mode", "parent_scope"}
         and phase["schema"] == PHASE_SCHEMA and phase["mode"] == "DELTA"
         and raw == inputs.canonical(phase), "PHASE_FIELDS")
    raw_scope = inputs.read_bound(root, main_ref(phase["parent_scope"]))
    scope = inputs.strict_json(raw_scope)
    need(type(scope) is dict and set(scope) == {"schema", "asset_id", "transaction_id",
        "certificate", "environment", "contract_sha256", "snapshot_sha256", "kernel"}
        and scope["schema"] == SCOPE_SCHEMA and raw_scope == inputs.canonical(scope),
        "PARENT_SCOPE_FIELDS")
    need(query.digest(scope) == q["parent_scope_sha256"], "EXACT_PARENT_SCOPE")
    for field in ("asset_id", "transaction_id"):
        need(type(scope[field]) is str and scope[field], "PARENT_ID")
    for field in ("contract_sha256", "snapshot_sha256"):
        need(type(scope[field]) is str and inputs.SHA.fullmatch(scope[field]), "PARENT_DIGEST")
    kernel = scope["kernel"]
    need(type(kernel) is dict and set(kernel) == {"requested_roots", "declarations",
        "modules", "artifacts_by_module", "module_sources", "root_inputs"},
        "KERNEL_SCOPE_FIELDS")
    expected = query.parent_delta_query({k: v for k, v in q.items()
        if k not in {"parent_scope_sha256", "parent_cutoffs"}} |
        {"schema": query.QUERY_SCHEMA_V3, "mode": "DISCOVER"},
        query.digest(scope), kernel["declarations"])
    need(q == expected, "EXACT_PARENT_CUTS")
    for name in ("certificate", "environment"):
        inputs.read_bound(root, main_ref(scope[name]))
    refs = [value["phase_context"], phase["parent_scope"], scope["certificate"], scope["environment"]]
    return phase, scope, refs


def assert_custody(root, pinned, scope, selected, q):
    """Every cutoff's original source/artifact is in this actual guarded map."""
    current = {str(inputs.resolve_file(root, pinned, ref)).casefold(): ref for ref in selected}
    kernel = scope["kernel"]
    modules = {r["declaring_module"] for r in kernel["declarations"].values()}
    need(set(kernel["artifacts_by_module"]) == set(kernel["module_sources"])
         == set(kernel["modules"]) == modules, "PARENT_MODULE_DOMAIN")
    arts = {r["module"]: r["olean_parts"] for r in q["import_artifacts"]}
    def resolved(ref):
        path = Path(ref["path"])
        return path if path.is_absolute() else Path(root) / path
    for module in sorted(modules):
        original = kernel["artifacts_by_module"][module]
        need(module in arts and [str(resolved(r)).casefold() for r in original] ==
             [str(Path(p)).casefold() for p in arts[module]], "PARENT_EXPLICIT_ARTIFACT_IDENTITY")
    refs = [*kernel["root_inputs"], *kernel["module_sources"].values(),
            *(ref for parts in kernel["artifacts_by_module"].values() for ref in parts)]
    for ref in refs:
        need(type(ref) is dict and set(ref) == {"path", "bytes", "sha256"},
             "PARENT_FILE_IDENTITY")
        actual = current.get(str(resolved(ref)).casefold())
        need(actual is not None and all(actual[k] == ref[k] for k in ("bytes", "sha256")),
             "PARENT_CUTOFF_OUTSIDE_CURRENT_NATIVE_CUSTODY:" + ref["path"])
