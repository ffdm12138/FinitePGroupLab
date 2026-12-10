"""Explicit compact semantic wire; read-only, lossless, no native authority.

The raw compact stream is bounded by the unchanged 8 MiB semantic policy.
Each reconstructed logical record is counted incrementally before Expr or
canonical-hash validation. A fixed per-DECL LZSS byte frame is decoded one record at a time; its exact
JSON bytes, canonical compression and Base64 are checked before the same
original semantic validation. No expanded wire batch is materialized or passed
to theorem_tree.parse_output. Per-record and closure validation below is
copied mechanically from its frozen current parser; the original stays intact.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from bounded_inspection_contract import InspectionError, need, limits_checked
import theorem_tree as tree
from theorem_tree import (BODY_CODEC, TYPE_CODEC, DECL_FIELDS, KINDS, canonical,
    digest, name_list, name_parts, name_text, validate_expr, type_binder_inventory,
    topological_order)

SCHEMA = "FPG_COMPACT_SEMANTIC_INSPECTION_V1"
FOOTER_SCHEMA = "FPG_COMPACT_SEMANTIC_COMPLETE_V1"
EXPR_WIRE_CODEC = "LEAN_EXPR_DAG_ATOM_REFERENCE_JSON_V1"
FIXED_LIMITS = {
    "max_declarations": 4096, "max_expression_nodes": 500000,
    "max_type_nodes": 200000, "max_type_depth": 512,
    "max_record_bytes": 4194304, "max_batch_bytes": 8388608,
    "max_dependencies": 10000, "pp_steps": 100000, "recursion_depth": 2048,
}
PREFIXES = {
    "header": "FPG_SEMANTIC_HEADER_V1 ",
    "module": "FPG_SEMANTIC_MODULE_V1 ",
    "atom": "FPG_SEMANTIC_ATOM_V1 ",
    "origin": "FPG_SEMANTIC_ORIGIN_V1 ",
    "symbol": "FPG_SEMANTIC_SYMBOL_V1 ",
    "declaration": "FPG_SEMANTIC_DECL_V1 ",
    "declaration_lz": "FPG_SEMANTIC_DECL_LZ_V1 ",
    "footer": "FPG_SEMANTIC_FOOTER_V1 ",
}
NAME_NODE_TAGS = frozenset({"const", "lam", "forall", "let", "proj"})


def streaming_digest(value):
    """Exactly the existing canonical digest, without one expanded text value."""
    result = hashlib.sha256()
    for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False,
            sort_keys=True, separators=(",", ":")).iterencode(value):
        result.update(chunk.encode("utf-8"))
    return result.hexdigest()


def _logical_record_budget(kind, row, limits):
    used = len(tree.PREFIXES[kind].encode("utf-8")) + 1
    for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False,
            sort_keys=True, separators=(",", ":")).iterencode(row):
        used += len(chunk.encode("utf-8"))
        need(used <= limits["max_record_bytes"], "LOGICAL_RECORD_BUDGET")
    return used


def _letter_like(code):
    """Exact Init.Meta.Defs.isLetterLike ranges in the pinned toolchain."""
    return (
        0x3B1 <= code <= 0x3C9 and code != 0x3BB
        or 0x391 <= code <= 0x3A9 and code not in {0x3A0, 0x3A3}
        or 0x3CA <= code <= 0x3FB
        or 0x1F00 <= code <= 0x1FFE
        or 0x2100 <= code <= 0x214F
        or 0x1D49C <= code <= 0x1D59F
        or 0xC0 <= code <= 0xFF and code not in {0xD7, 0xF7}
        or 0x100 <= code <= 0x17F
    )


def _ascii_alpha(char):
    # Lean Char.isAlpha is ASCII, not Python str.isalpha.
    return "a" <= char <= "z" or "A" <= char <= "Z"


def _id_first(char):
    return _ascii_alpha(char) or char == "_" or _letter_like(ord(char))


def _id_rest(char):
    code = ord(char)
    return (_ascii_alpha(char) or "0" <= char <= "9" or char in "_'!?"
        or _letter_like(code) or 0x2080 <= code <= 0x2089
        or 0x2090 <= code <= 0x209C or 0x1D62 <= code <= 0x1D6A or code == 0x2C7C)


def name_display(parts):
    """Pinned Lean.Name.toString with default escape=true and isToken=false.

    Mirrors Init.Data.ToString.Name, Init.Meta.Defs, Init.Prelude and
    Init.Data.Char.Basic on the exact existing name_parts domain. It never
    parses a dotted display back into components. Macro and inaccessible
    detection examines the last string component after numeric suffixes,
    exactly as the recursive Lean functions do.
    """
    name_parts(parts)
    if not parts:
        return "[anonymous]"
    last_string = next((value for tag, value in reversed(parts) if tag == "s"), None)
    inaccessible = last_string is not None and ("\u271d" in last_string or last_string == "_inaccessible")
    macros = last_string == "_hyg"
    pseudo = (parts == [["s", "_"]] or
              parts[0][0] == "s" and parts[0][1].startswith(("#", "?")))
    escape = not (inaccessible or macros or pseudo)
    output = []
    for tag, value in parts:
        if tag == "n":
            output.append(str(value))
        elif (not escape or "\u00bb" in value or
              bool(value) and _id_first(value[0]) and all(_id_rest(char) for char in value[1:])):
            output.append(value)
        else:
            output.append("\u00ab" + value + "\u00bb")
    return ".".join(output)


class _Dictionaries:
    def __init__(self):
        self.atoms, self.origins, self.symbols = [], [], []
        self.atom_keys, self.origin_keys = set(), set()
        self.symbol_atoms, self.symbol_names = set(), set()
        self.used_atoms, self.used_origins, self.used_symbols = set(), set(), set()

    @staticmethod
    def _index(value, table, label):
        need(type(value) is int and 0 <= value < len(table), label)
        return value

    def atom(self, value):
        index = self._index(value, self.atoms, "COMPACT_ATOM_REFERENCE")
        self.used_atoms.add(index)
        return self.atoms[index]

    def origin(self, value):
        index = self._index(value, self.origins, "COMPACT_ORIGIN_REFERENCE")
        self.used_origins.add(index)
        return self.origins[index]

    def symbol(self, value):
        index = self._index(value, self.symbols, "COMPACT_SYMBOL_REFERENCE")
        self.used_symbols.add(index)
        return self.symbols[index]

    def append(self, kind, row):
        need(type(row) is list, "COMPACT_DICTIONARY_ARRAY")
        table = {"atom": self.atoms, "origin": self.origins, "symbol": self.symbols}[kind]
        need(len(row) == (4 if kind == "symbol" else 2)
             and type(row[0]) is int and row[0] == len(table), "COMPACT_CONTIGUOUS_ID")
        if kind == "atom":
            parts = row[1]
            name_parts(parts)
            key = canonical(parts)
            need(key not in self.atom_keys, "COMPACT_DUPLICATE_TYPED_NAME")
            self.atom_keys.add(key)
            table.append(parts)
        elif kind == "origin":
            name = row[1]
            need(type(name) is str and name and name not in self.origin_keys,
                 "COMPACT_DUPLICATE_OR_INVALID_ORIGIN")
            self.origin_keys.add(name)
            table.append(name)
        else:
            parts, name, origin = self.atom(row[1]), row[2], self.origin(row[3])
            need(bool(parts) and type(name) is str and bool(name)
                 and row[1] not in self.symbol_atoms and name not in self.symbol_names,
                 "COMPACT_SYMBOL_NAME_ALIAS")
            need(name_display(parts) == name, "COMPACT_SYMBOL_DISPLAY_BINDING")
            self.symbol_atoms.add(row[1])
            self.symbol_names.add(name)
            table.append({"name_components": parts, "name": name, "declaring_module": origin})

    def all_used(self):
        need(self.used_atoms == set(range(len(self.atoms)))
             and self.used_origins == set(range(len(self.origins)))
             and self.used_symbols == set(range(len(self.symbols))), "COMPACT_UNUSED_DICTIONARY")


def _expand_expr(value, dictionaries, limits):
    if value is None:
        return None
    need(type(value) is dict and set(value) == {"codec", "root", "nodes", "levels"}
         and value["codec"] == EXPR_WIRE_CODEC, "COMPACT_EXPR_SCHEMA")
    nodes, levels = value["nodes"], value["levels"]
    need(type(nodes) is list and type(levels) is list
         and len(nodes) + len(levels) <= limits["max_type_nodes"], "TYPE_NODE_BUDGET")
    expanded_nodes, expanded_levels = [], []
    for node in nodes:
        need(type(node) is list and bool(node) and type(node[0]) is str, "EXPR_NODE")
        if node[0] in NAME_NODE_TAGS:
            need(len(node) >= 2, "COMPACT_EXPR_NAME_SLOT")
            expanded_nodes.append([node[0], dictionaries.atom(node[1]), *node[2:]])
        else:
            expanded_nodes.append(node)
    for node in levels:
        need(type(node) is list and bool(node) and type(node[0]) is str, "LEVEL_NODE")
        if node[0] == "param":
            need(len(node) == 2, "LEVEL_PARAM")
            expanded_levels.append(["param", dictionaries.atom(node[1])])
        else:
            expanded_levels.append(node)
    return {"codec": TYPE_CODEC, "root": value["root"],
            "nodes": expanded_nodes, "levels": expanded_levels}


def _symbol_list(values, dictionaries):
    need(type(values) is list, "COMPACT_SYMBOL_VECTOR")
    return [dictionaries.symbol(value) for value in values]


def _expand_declaration(value, dictionaries, limits):
    need(type(value) is list and len(value) == 14, "COMPACT_DECLARATION_ARITY")
    own = dictionaries.symbol(value[0])
    need(type(value[1]) is list, "LEVEL_PARAMETERS")
    level_parameters = [dictionaries.atom(index) for index in value[1]]
    type_symbols = _symbol_list(value[9], dictionaries)
    body_symbols = _symbol_list(value[10], dictionaries)
    axioms = _symbol_list(value[11], dictionaries)
    # Typed symbols have one exact display and one exact original module.
    # Union and origin pairs are mathematical functions of these full vectors.
    by_name = {item["name"]: item for item in type_symbols + body_symbols}
    dependencies = sorted(by_name)
    row = {
        **own, "level_parameters": level_parameters, "declaration_kind": value[2],
        "elaborated_type": value[3],
        "type_expr": _expand_expr(value[4], dictionaries, limits),
        "definition_expr": _expand_expr(value[5], dictionaries, limits),
        "body_status": value[6], "body_representation": value[7],
        "type_display_authoritative": value[8],
        "type_dependencies": [item["name"] for item in type_symbols],
        "body_dependencies": [item["name"] for item in body_symbols],
        "dependencies": dependencies,
        "dependency_origins": [[name, by_name[name]["declaring_module"]] for name in dependencies],
        "axioms": [item["name"] for item in axioms],
        "type_scan_nodes": value[12], "body_scan_nodes": value[13],
    }
    # Names/strings remain shared references; only this bounded counter expands
    # their serialization, and it aborts before any expensive semantic hashing.
    _logical_record_budget("declaration", row, limits)
    return row


# Fixed per-declaration byte transport. Logical records/validators below remain unchanged.
_LZ_BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _lz_pack(data):
    """Deterministic last-candidate LZSS: 4096 slots/window, match length 3..18."""
    need(type(data) is bytes and len(data) <= FIXED_LIMITS["max_record_bytes"],
         "COMPACT_LZ_INPUT_BUDGET")
    size, cursor = len(data), 0
    positions = [-1] * 4096
    output = bytearray()
    def key(offset):
        return ((data[offset] * 257 + data[offset + 1]) * 257 + data[offset + 2]) & 4095
    while cursor < size:
        flag_offset = len(output)
        output.append(0)
        flags = 0
        for bit in range(8):
            if cursor >= size:
                break
            count, previous = 0, -1
            if cursor + 2 < size:
                previous = positions[key(cursor)]
                if (previous >= 0 and 0 < cursor - previous <= 4096
                        and data[previous:previous + 3] == data[cursor:cursor + 3]):
                    count = 3
                    bound = min(18, size - cursor)
                    while count < bound and data[previous + count] == data[cursor + count]:
                        count += 1
            if count >= 3:
                flags |= 1 << bit
                code = ((cursor - previous - 1) << 4) | (count - 3)
                output.extend((code & 255, code >> 8))
                stop = cursor + count
            else:
                output.append(data[cursor])
                stop = cursor + 1
            while cursor < stop:
                if cursor + 2 < size:
                    positions[key(cursor)] = cursor
                cursor += 1
        output[flag_offset] = flags
    return bytes(output)


def _lz_unpack(data, length, limit):
    need(type(length) is int and 0 <= length <= limit, "COMPACT_LZ_DECODED_BUDGET")
    need(type(data) is bytes, "COMPACT_LZ_BYTES")
    output, cursor = bytearray(), 0
    while len(output) < length:
        need(cursor < len(data), "COMPACT_LZ_TRUNCATED_FLAGS")
        flags = data[cursor]
        cursor += 1
        for bit in range(8):
            if len(output) == length:
                need(flags >> bit == 0, "COMPACT_LZ_UNUSED_FLAGS")
                break
            if flags & (1 << bit):
                need(cursor + 2 <= len(data), "COMPACT_LZ_TRUNCATED_MATCH")
                code = data[cursor] | (data[cursor + 1] << 8)
                cursor += 2
                distance, count = (code >> 4) + 1, (code & 15) + 3
                need(distance <= len(output), "COMPACT_LZ_BACK_REFERENCE")
                need(len(output) + count <= length and len(output) + count <= limit,
                     "COMPACT_LZ_OVEREXPANSION")
                for _ in range(count):
                    output.append(output[-distance])
            else:
                need(cursor < len(data), "COMPACT_LZ_TRUNCATED_LITERAL")
                output.append(data[cursor])
                cursor += 1
    need(cursor == len(data), "COMPACT_LZ_TRAILING_BYTES")
    return bytes(output)


def _lz_base64_encode(data):
    need(type(data) is bytes, "COMPACT_LZ_BYTES")
    output = bytearray()
    for offset in range(0, len(data), 3):
        first = data[offset]
        second = data[offset + 1] if offset + 1 < len(data) else 0
        third = data[offset + 2] if offset + 2 < len(data) else 0
        output.append(_LZ_BASE64_ALPHABET[first >> 2])
        output.append(_LZ_BASE64_ALPHABET[((first & 3) << 4) | (second >> 4)])
        output.append(_LZ_BASE64_ALPHABET[((second & 15) << 2) | (third >> 6)]
                      if offset + 1 < len(data) else 61)
        output.append(_LZ_BASE64_ALPHABET[third & 63] if offset + 2 < len(data) else 61)
    return output.decode("ascii")


def _lz_base64_decode(value, limit):
    need(type(value) is str and len(value) % 4 == 0, "COMPACT_LZ_BASE64_SHAPE")
    need(all(ord(char) < 128 for char in value), "COMPACT_LZ_BASE64_ASCII")
    padding = 2 if value.endswith("==") else 1 if value.endswith("=") else 0
    need("=" not in (value[:-padding] if padding else value), "COMPACT_LZ_BASE64_PADDING")
    size = len(value) // 4 * 3 - padding
    need(0 <= size <= limit, "COMPACT_LZ_PACKED_BUDGET")
    alphabet = {byte: index for index, byte in enumerate(_LZ_BASE64_ALPHABET)}
    source = value.encode("ascii")
    need(all(byte in alphabet or byte == 61 for byte in source), "COMPACT_LZ_BASE64_ALPHABET")
    output = bytearray()
    for offset in range(0, len(source), 4):
        first, second = alphabet.get(source[offset], -1), alphabet.get(source[offset + 1], -1)
        third = 0 if source[offset + 2] == 61 else alphabet.get(source[offset + 2], -1)
        fourth = 0 if source[offset + 3] == 61 else alphabet.get(source[offset + 3], -1)
        need(first >= 0 and second >= 0 and third >= 0 and fourth >= 0,
             "COMPACT_LZ_BASE64_ALPHABET")
        output.append((first << 2) | (second >> 4))
        if source[offset + 2] != 61:
            output.append(((second & 15) << 4) | (third >> 2))
        if source[offset + 3] != 61:
            output.append(((third & 3) << 6) | fourth)
    result = bytes(output)
    need(len(result) == size and _lz_base64_encode(result) == value,
         "COMPACT_LZ_BASE64_NONCANONICAL")
    return result


def _decode_lz_declaration(value, wire_bytes, limits):
    need(type(value) is list and len(value) == 2, "COMPACT_LZ_FRAME_ARITY")
    length, encoded = value
    # The declared decoded compact record is bounded BEFORE allocating decoded bytes.
    need(type(length) is int and 0 <= length
         and len(PREFIXES["declaration"].encode("utf-8")) + length + 1 <= limits["max_record_bytes"],
         "COMPACT_LZ_DECODED_BUDGET")
    need(type(wire_bytes) is int
         and wire_bytes < len(PREFIXES["declaration"].encode("utf-8")) + length + 1,
         "COMPACT_LZ_NON_BENEFICIAL_FRAME")
    packed = _lz_base64_decode(encoded, length + (length + 7) // 8)
    raw = _lz_unpack(packed, length, limits["max_record_bytes"])
    # Mandatory deterministic recompression rejects alternative valid tokenizations.
    need(_lz_pack(raw) == packed, "COMPACT_LZ_NONCANONICAL")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise InspectionError("COMPACT_LZ_INVALID_UTF8") from None
    return tree.strict_json(text)


# BEGIN_FROZEN_ORIGINAL_RECORD_VALIDATION
def _consume_record(kind, row, *, expected_exports, expected_scope, limits, header, footer, modules, declarations):
    if kind == "header":
        need(header is None and not modules and not declarations, "HEADER_ORDER_OR_DUPLICATE")
        need(set(row) == {"schema", "exports", "scope_modules", "limits", "type_codec",
                          "body_identity_codec", "type_display_mode", "assurance"}, "HEADER_FIELDS")
        need(row["schema"] == SCHEMA and row["exports"] == expected_exports
             and row["scope_modules"] == expected_scope and row["limits"] == limits
             and row["type_codec"] == TYPE_CODEC and row["body_identity_codec"] == BODY_CODEC
             and row["type_display_mode"] == "NONAUTHORITATIVE_PRETTY_IMPLICIT_ARGUMENTS_HIDDEN"
             and row["assurance"] == "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY", "HEADER_BINDING")
        header = row
        return header, footer
    need(header is not None, "HEADER_MISSING")
    if kind == "module":
        need(not declarations and set(row) == {"module", "olean_path", "imports", "has_data"},
             "MODULE_ORDER_OR_FIELDS")
        module = row["module"]
        need(type(module) is str and module in expected_scope and module not in modules
             and row["has_data"] is True and type(row["olean_path"]) is str
             and bool(row["olean_path"]) and type(row["imports"]) is list, "MODULE_BINDING")
        imported = set()
        for imp in row["imports"]:
            need(type(imp) is dict and set(imp) == {"module", "import_all", "exported", "meta"},
                 "IMPORT_FIELDS")
            need(type(imp["module"]) is str and bool(imp["module"])
                 and all(type(imp[k]) is bool for k in ("import_all", "exported", "meta")),
                 "IMPORT_BINDING")
            identity = (imp["module"], imp["import_all"], imp["exported"], imp["meta"])
            need(identity not in imported, "DUPLICATE_IMPORT_RECORD")
            imported.add(identity)
        modules[module] = row
    elif kind == "declaration":
        need(set(modules) == set(expected_scope) and set(row) == DECL_FIELDS, "DECLARATION_FIELDS")
        name = row["name"]
        need(type(name) is str and bool(name) and name not in declarations, "DECLARATION_NAME")
        need(len(declarations) < limits["max_declarations"], "DECLARATION_BUDGET")
        need(name_text(row["name_components"]) == name, "DECLARATION_NAME_COMPONENTS")
        need(type(row["level_parameters"]) is list, "LEVEL_PARAMETERS")
        for item in row["level_parameters"]:
            need(bool(item), "EMPTY_LEVEL_PARAMETER")
            name_parts(item)
        declared_universes = {canonical(item) for item in row["level_parameters"]}
        need(len(declared_universes) == len(row["level_parameters"]), "DUPLICATE_LEVEL_PARAMETER")
        need(row["declaring_module"] in modules and row["declaration_kind"] in KINDS,
             "DECLARATION_ORIGIN_OR_KIND")
        present = row["declaration_kind"] in {"definition", "theorem", "opaque"}
        need(row["body_status"] == ("PRESENT" if present else "NO_BODY")
             and row["body_representation"] == (BODY_CODEC if present else "NO_BODY"), "BODY_PRESENCE")
        need(type(row["elaborated_type"]) is str and bool(row["elaborated_type"].strip())
             and row["type_display_authoritative"] is False, "TYPE_DISPLAY")
        type_info = validate_expr(row["type_expr"], limits)
        need(type_info["universes"] <= declared_universes, "UNDECLARED_TYPE_UNIVERSE")
        if row["declaration_kind"] == "definition":
            need(row["definition_expr"] is not None, "DEFINITION_EXPRESSION_MISSING")
            body_info = validate_expr(row["definition_expr"], limits)
            need(body_info["universes"] <= declared_universes, "UNDECLARED_BODY_UNIVERSE")
        else:
            need(row["definition_expr"] is None, "UNREQUESTED_PROOF_TEXT")
        for key in ("type_dependencies", "body_dependencies", "dependencies", "axioms"):
            name_list(row[key], key.upper(), sorted_required=False)
            row[key] = sorted(row[key])
        need(type_info["constants"] == row["type_dependencies"], "TYPE_EXPRESSION_DEPENDENCIES")
        if row["declaration_kind"] == "definition":
            need(body_info["constants"] == row["body_dependencies"], "DEFINITION_EXPRESSION_DEPENDENCIES")
        need(row["dependencies"] == sorted(set(row["type_dependencies"]) | set(row["body_dependencies"])),
             "TYPE_BODY_UNION")
        need(len(row["type_dependencies"]) + len(row["body_dependencies"]) <= limits["max_dependencies"],
             "DEPENDENCY_BUDGET")
        need(present or not row["body_dependencies"], "NO_BODY_HAS_EDGES")
        origins = row["dependency_origins"]
        need(type(origins) is list and all(type(x) is list and len(x) == 2
             and all(type(s) is str and s for s in x) for x in origins), "DEPENDENCY_ORIGINS")
        need(len(origins) == len(row["dependencies"])
             and sorted(x[0] for x in origins) == row["dependencies"], "DEPENDENCY_ORIGIN_COVERAGE")
        row["dependency_origins"] = sorted(origins)
        need(all(type(row[k]) is int and 0 <= row[k] <= limits["max_expression_nodes"]
                 for k in ("type_scan_nodes", "body_scan_nodes")), "SCAN_COUNT")
        need(row["type_scan_nodes"] > 0 and (row["body_scan_nodes"] > 0 if present else row["body_scan_nodes"] == 0), "SCAN_COMPLETENESS")
        row["type_binder_inventory"] = type_binder_inventory(row["type_expr"], row["level_parameters"])
        row["type_sha256"] = hashlib.sha256(row["elaborated_type"].encode("utf-8")).hexdigest()
        row["type_expr_sha256"] = digest({"codec": TYPE_CODEC, "level_parameters": row["level_parameters"],
                                            "expression": row["type_expr"]})
        row["definition_expr_sha256"] = (
            digest({"codec": TYPE_CODEC, "expression": row["definition_expr"]})
            if row["definition_expr"] is not None else None)
        row["declaration_binding_sha256"] = digest({
            "name_components": row["name_components"], "declaring_module": row["declaring_module"],
            "declaration_kind": row["declaration_kind"], "type_expr_sha256": row["type_expr_sha256"]})
        declarations[name] = row
    else:
        need(set(row) == {"schema", "declarations", "count", "complete"}
             and row["schema"] == FOOTER_SCHEMA
             and row["complete"] is True and type(row["count"]) is int
             and row["count"] == len(declarations)
             and type(row["declarations"]) is list
             and len(row["declarations"]) == len(declarations)
             and sorted(row["declarations"]) == sorted(declarations), "FOOTER_COMPLETENESS")
        footer = row
    return header, footer

# END_FROZEN_ORIGINAL_RECORD_VALIDATION


def parse_output(raw, *, expected_exports, expected_scope, limits):
    limits = limits_checked(dict(limits))
    need(limits == FIXED_LIMITS, "COMPACT_FIXED_SEMANTIC_LIMITS")
    need(type(raw) is str and len(raw.encode("utf-8")) <= limits["max_batch_bytes"],
         "RAW_BATCH_BUDGET")
    name_list(expected_exports, "EXPECTED_EXPORTS", sorted_required=False)
    name_list(expected_scope, "EXPECTED_SCOPE", sorted_required=False)
    need(bool(expected_exports) and len(expected_exports) <= limits["max_declarations"]
         and 0 < len(expected_scope) <= limits["max_declarations"], "EXPECTED_QUERY_BUDGET")
    header = footer = None
    modules, declarations = {}, {}
    dictionaries = _Dictionaries()
    dictionaries_started = False
    logical_bytes = 0
    for line in raw.splitlines():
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
        "footer": footer, "raw_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "transport": {"schema": "FPG_COMPACT_SEMANTIC_TRANSPORT_V1",
            "raw_bytes": len(raw.encode("utf-8")), "logical_record_bytes_sum": logical_bytes,
            "atoms": len(dictionaries.atoms), "origins": len(dictionaries.origins),
            "symbols": len(dictionaries.symbols), "expanded_batch_materialized": False},
        "assurance": "LOADED_CHECKED_ENVIRONMENT_NOT_FRESH_REPLAY"}
