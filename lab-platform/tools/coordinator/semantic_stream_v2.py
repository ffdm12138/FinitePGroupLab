"""Staged isolated reader: V1 owns all logical record and closure validation. No native-interval authority."""
import hashlib
import semantic_wire_v2 as wire_v2
import bounded_metadata as owner
import bounded_semantic_compact as old
from bounded_semantic_compact import (
    limits_checked, need, FIXED_LIMITS, name_list, _Dictionaries, PREFIXES, tree, _decode_lz_declaration,
    _expand_declaration, _symbol_list, _logical_record_budget, _consume_record, topological_order, SCHEMA)
def parse_v2_stream(wire_lines, *, query_sha, expected_exports, expected_scope, limits):
    """Verify the ordered full decoded stream with the original V1 record, scope and graph checks."""
    owner._checked_compact_decoder()
    digest_raw=hashlib.sha256(); length_raw=0
    rows=wire_v2.unpack(wire_lines,query_sha,old)
    limits = limits_checked(dict(limits))
    need(limits == FIXED_LIMITS, "COMPACT_FIXED_SEMANTIC_LIMITS")
    name_list(expected_exports, "EXPECTED_EXPORTS", sorted_required=False)
    name_list(expected_scope, "EXPECTED_SCOPE", sorted_required=False)
    need(bool(expected_exports) and len(expected_exports) <= limits["max_declarations"]
         and 0 < len(expected_scope) <= limits["max_declarations"], "EXPECTED_QUERY_BUDGET")
    header = footer = None
    modules, declarations = {}, {}
    dictionaries = _Dictionaries()
    dictionaries_started = False
    logical_bytes = 0
    for line_raw in rows:
        length_raw += len(line_raw); digest_raw.update(line_raw)
        need(length_raw <= wire_v2.RAW and line_raw.endswith(b"\n") and b"\r" not in line_raw, "V2_DECODED_BOUND")
        line = line_raw[:-1].decode("utf-8", "strict")
        hit = next(((kind, prefix) for kind, prefix in PREFIXES.items() if line.startswith(prefix)), None)
        if hit is None:
            need(not line.startswith("FPG_"), "MIXED_WIRE_SCHEMA")
            continue
        need(footer is None, "TRAILING_WIRE_AFTER_FOOTER")
        kind, prefix = hit
        need(len((line + "\n").encode("utf-8")) <= limits["max_record_bytes"], "RAW_RECORD_BUDGET")
        value = tree.strict_json(line[len(prefix):])
        if kind == "declaration_lz":
            value = _decode_lz_declaration(value, len((line + "\n").encode("utf-8")), limits)
            kind = "declaration"
        if kind in {"atom", "origin", "symbol"}:
            need(header is not None and set(modules) == set(expected_scope), "COMPACT_DICTIONARY_ORDER")
            dictionaries_started = True
            dictionaries.append(kind, value)
            continue
        if kind == "declaration":
            row = _expand_declaration(value, dictionaries, limits)
        elif kind == "footer":
            need(type(value) is dict and set(value) == {"schema", "declarations", "count", "complete"},
                 "FOOTER_COMPLETENESS")
            row = {**value, "declarations": [
                item["name"] for item in _symbol_list(value["declarations"], dictionaries)]}
        else:
            need(type(value) is dict, "WIRE_OBJECT")
            need(kind != "module" or not dictionaries_started, "COMPACT_MODULE_ORDER")
            row = value
        logical_bytes += _logical_record_budget(kind, row, limits)
        header, footer = _consume_record(kind, row, expected_exports=expected_exports,
            expected_scope=expected_scope, limits=limits, header=header, footer=footer,
            modules=modules, declarations=declarations)
    dictionaries.all_used()
    # BEGIN_FROZEN_ORIGINAL_CLOSURE_VALIDATION
    need(header is not None and footer is not None and set(modules) == set(expected_scope)
         and set(expected_exports) <= set(declarations), "INCOMPLETE_INSPECTION")
    for row in declarations.values():
        for dep, module in row["dependency_origins"]:
            need(module not in modules or dep in declarations, "LOCAL_PARENT_NOT_INSPECTED:" + dep)
            if dep in declarations:
                need(declarations[dep]["declaring_module"] == module, "PARENT_ORIGIN_MISMATCH")
    topological_order({n: [p for p in r["dependencies"] if p in declarations]
                       for n, r in declarations.items()})
    # END_FROZEN_ORIGINAL_CLOSURE_VALIDATION
    return {"schema": SCHEMA, "header": header, "modules": modules, "declarations": declarations,
        "footer": footer, "raw_sha256": digest_raw.hexdigest(),
        "transport": {"schema": "FPG_COMPACT_SEMANTIC_TRANSPORT_V1",
            "raw_bytes": length_raw, "logical_record_bytes_sum": logical_bytes,
            "atoms": len(dictionaries.atoms), "origins": len(dictionaries.origins),
            "symbols": len(dictionaries.symbols), "expanded_batch_materialized": False},
        "assurance": "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY"}
