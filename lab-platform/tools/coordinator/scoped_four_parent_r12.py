"""Combine exactly four authenticated direct imports using the unchanged two-parent reader."""
from graphlib import CycleError, TopologicalSorter

import build_intent_policy as guard
import native_module_contract as native
import scoped_parent_union_r12 as union
import native_publication_state as publication_inputs
import theorem_tree_leaf as leaf


def _check_cross_edges(root, parents, names):
    """A dependency cycle across pairs must have edges crossing in both directions."""
    graph = {}
    for entry in parents:
        raw = leaf.bound(root, entry["setup"], retain=True, limit=leaf.MAX_JSON_BYTES)
        name = entry["module"]
        rows = native._setup_map(leaf.strict_json(raw), name)
        graph[name] = names.intersection(rows)
    try:
        tuple(TopologicalSorter(graph).static_order())
    except CycleError as error:
        raise ValueError("PARENT_UNION:CYCLIC_DIRECT_PARENTS") from error


def assemble(root, module, parents):
    """Validate two genuine pairs, then reconcile their actual serialized tables."""
    union.require(isinstance(parents, (list, tuple)) and len(parents) == 4, "FOUR_PARENT_COUNT")
    names = [p["module"] for p in parents]
    union.require(isinstance(module, str) and guard._NATIVE_MODULE_RE.fullmatch(module)
                   and all(isinstance(n, str) and guard._NATIVE_MODULE_RE.fullmatch(n) for n in names),
                   "FOUR_MODULE_SCOPE")
    union.require(len(set(names)) == 4 and module not in names, "FOUR_DISTINCT_PARENTS")

    left = publication_inputs.assemble(root, module, parents[:2])
    right = publication_inputs.assemble(root, module, parents[2:])
    head, tail, rows = union.table_fragments(left, module, module)
    right_head, right_tail, other = union.table_fragments(right, module, module)
    union.require((head, tail) == (right_head, right_tail), "ENVELOPE")

    if not rows.keys().isdisjoint(names[2:]) and not other.keys().isdisjoint(names[:2]):
        _check_cross_edges(root, parents, set(names))
    for name, piece in other.items():
        union.require(name not in rows or rows[name] == piece, "OVERLAP:" + name)
        rows[name] = piece

    ordered = sorted(rows, reverse=True)
    result = head + b',\n  '.join(rows[name] for name in ordered) + tail
    _, _, checked = union.table_fragments(result, module, module)
    union.require(list(checked) == ordered and checked == rows, "COMBINED_ROW")
    return result
