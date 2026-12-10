"""Eligibility for positive custody uses of two identified V1 native publications.

These are negative historical facts. Returning from a check grants no authority.
Callers must authenticate the actual producer via their ordinary positive path.
"""
from pathlib import Path


# build id, published module, original canonical olean size/SHA and consuming B1
EXPOSURES = (
    ("B-20261121T095730Z-2ea86a71",
     "FinitePGroups.FrontierR4.PGroupOriginalCentralizerQuotientBalance",
     694056, "d72007a726bcf6e8b9795ca0d761b0f8fcf391a3d2aa338dc9f62f67e723c7a6",
     "B-20261121T101330Z-2958b073"),
    ("B-20261121T101438Z-14d0de9d",
     "FinitePGroups.FrontierR4.PGroupOriginalNamedPeriodCochain",
     314544, "5e4a16b7e142aa09cee950861e7a41a544a3d82da6871567d428ff620081bbd4",
     "B-20261121T101618Z-b775e047"),
)
EXPOSED_BUILDS = frozenset(bid for row in EXPOSURES for bid in (row[0], row[4]))


import fresh_full_tree as _static_fresh_full_tree
import theorem_tree_leaf as _static_theorem_tree_leaf

def require_build(build_id):
    if build_id in EXPOSED_BUILDS:
        raise ValueError("HISTORICAL_NATIVE_INPUT_CUSTODY_UNRESOLVED:" + build_id)


def require_recorded_inputs(inputs):
    """Check only actual custody edges from an authenticated native before record."""
    for entry in (inputs.get("b1"), inputs.get("parent"), *inputs.get("parents", ()),
                  *inputs.get("siblings", ())):
        if isinstance(entry, dict) and "build_id" in entry:
            require_build(entry["build_id"])


def require_historical_origin(root, module, current, original, locator):
    """A verified full tree can establish independent production of identical bytes."""
    for _, name, size, digest, _ in EXPOSURES:
        if (module, current["bytes"], current["sha256"]) != (name, size, digest):
            continue
        tree = _static_fresh_full_tree
        build_id = locator["broker_job"]["build_id"]
        require_build(build_id)
        path = tree.module_output_paths(root, build_id, module)["olean"]
        if original["path"] != path.relative_to(root).as_posix():
            raise ValueError("HISTORICAL_NATIVE_INDEPENDENT_TREE_OUTPUT_REQUIRED:" + module)


def _producer_edges(inputs):
    return [e for e in (inputs.get("parent"), *inputs.get("parents", ()), *inputs.get("siblings", ()))
            if isinstance(e, dict) and "build_id" in e]


def _find_producer(root, inputs, module):
    leaf = _static_theorem_tree_leaf
    pending = _producer_edges(inputs)
    seen, origins = {}, {}
    while pending:
        edge = pending.pop()
        bid = edge["build_id"]
        require_build(bid)
        if bid in seen:
            if seen[bid] != edge:
                raise ValueError("HISTORICAL_NATIVE_INCONSISTENT_PARENT:" + bid)
            continue
        seen[bid] = edge
        if edge.get("module") == module:
            origins[bid] = edge
            continue
        before = edge.get("before")
        if before is None:
            continue
        if before["path"] != ".coord/build_exit/" + bid + ".module.before.json":
            raise ValueError("HISTORICAL_NATIVE_PARENT_BEFORE_ORIGIN:" + bid)
        data = leaf.strict_json(leaf.bound(root, before, retain=True, limit=leaf.MAX_JSON_BYTES))
        if "inputs" in data:
            if data["job"]["build_id"] != bid:
                raise ValueError("HISTORICAL_NATIVE_PARENT_BEFORE_ORIGIN:" + bid)
            require_recorded_inputs(data["inputs"])
            pending.extend(_producer_edges(data["inputs"]))
    if len(origins) != 1:
        raise ValueError("HISTORICAL_NATIVE_INDEPENDENT_PRODUCER_REQUIRED:" + module)
    return next(iter(origins.values()))


def require_inherited_setup(root, raw, inputs, module_producer):
    """An inherited exposed module needs a distinct proven producer in the bound inputs."""
    leaf = _static_theorem_tree_leaf
    # These ASCII leaf names occur in the keys and paths. Account for JSON
    # unicode escapes and Windows' case-insensitive path component matching.
    folded = raw.lower()
    if b"\\u" not in folded and not any(
            row[1].rsplit(".", 1)[1].lower().encode("ascii") in folded for row in EXPOSURES):
        return
    entries = leaf.strict_json(raw)["importArts"]
    names = {row[1] for row in EXPOSURES}
    paths = {root / ".lake/build/lib/lean" / (name.replace(".", "/") + ".olean"): name
             for name in names}
    selected = {}
    for module, groups in entries.items():
        for group in groups:
            for raw_path in group:
                path = Path(raw_path)
                name = paths.get(path)
                if name is None and (module not in names or path.suffix.lower() != ".olean"):
                    continue
                if name != module or module in selected:
                    raise ValueError("HISTORICAL_NATIVE_IMPORT_ORIGIN:" + module)
                selected[module] = path
    for module in names.intersection(entries):
        if module not in selected:
            raise ValueError("HISTORICAL_NATIVE_IMPORT_ORIGIN:" + module)
    if not selected:
        return

    # Only previously bound actual custody edges may nominate a different
    # producer. Certify it through the existing official producer entry.
    for module, path in selected.items():
        edge = _find_producer(root, inputs, module)
        other = module_producer(root, module, {"build_id": edge["build_id"], "output": edge["output"]})
        _, current = leaf.file_bytes(root, path)
        if current != edge["olean"] or current not in other["artifacts"]:
            raise ValueError("HISTORICAL_NATIVE_INDEPENDENT_PRODUCER_ARTIFACT:" + module)
