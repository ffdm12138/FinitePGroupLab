"""Exact ancestor query and Lean transport, with no ledger or native authority.

The original V1/V2/V3 contract and render bytes live here. The mathematical
parser, input snapshots, original native interval and final acceptance remain
in ancestor_kernel; importing this module never certifies a proof.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
from typing import Any

LEAN_TEMPLATE_PATHS = ("tools/coordinator/bounded_ancestor_kernel.lean",
                       "tools/coordinator/bounded_ancestor_kernel_compact.lean")

QUERY_SCHEMA = "BOUNDED_ANCESTOR_KERNEL_QUERY_V1"


QUERY_SCHEMA_V2 = "BOUNDED_ANCESTOR_KERNEL_QUERY_V2"


QUERY_SCHEMA_V3 = "BOUNDED_ANCESTOR_KERNEL_QUERY_V3"


COMPACT_ENCODING_SCHEMA = "BOUNDED_ANCESTOR_DECLARATION_ARRAY_V1"


COMPACT_PREFIX = "FPG_ANCESTOR_COMPACT_V1 "


COMPACT_DECLARATION_FIELDS = (
    "id", "name", "name_components", "module", "kind", "type", "body", "structural",
    "mutual", "constructors", "inductive", "rule_constructors", "has_body", "scan_nodes",
    "type_checked", "body_checked", "structural_checked",
)


CHUNK_ENCODING_SCHEMA = "BOUNDED_ANCESTOR_CHUNKED_STRING_V1"


CHUNK_CHARACTERS = 8192
FILE_ENCODING_SCHEMA = "BOUNDED_ANCESTOR_GUARDED_QUERY_FILE_V1"


def uses_query_file(query: dict) -> bool:
    encoding = query.get("encoding")
    return type(encoding) is dict and encoding.get("schema") == FILE_ENCODING_SCHEMA


def _query_file_path(value: Any) -> str:
    # Only one literal local Windows path; no CWD, environment or search fallback.
    need(type(value) is str and re.match(r"[A-Za-z]:/", value) is not None
         and "\\" not in value and ":" not in value[2:]
         and all(ord(c) >= 32 for c in value)
         and all(part not in {"", ".", ".."} and not part.endswith((".", " "))
                 for part in value[3:].split("/"))
         and PureWindowsPath(value).as_posix() == value, "QUERY_FILE_PATH")
    return value


LIMIT_KEYS = {"max_declarations", "max_edges", "max_expression_nodes",
              "max_total_expression_nodes", "max_record_bytes", "max_batch_bytes",
              "max_import_modules", "max_regions"}


_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")


_DECLARATION = re.compile(r"[A-Za-z_π][A-Za-z0-9_π]*(?:\.[A-Za-z_π][A-Za-z0-9_π]*)*\Z")


_SHA = re.compile(r"[0-9a-f]{64}\Z")


class AncestorKernelError(ValueError):
    pass


def need(value: bool, reason: str) -> None:
    if not value:
        raise AncestorKernelError(reason)


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def strict_json(raw: str | bytes) -> Any:
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "DUPLICATE_JSON_KEY:" + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(
                          AncestorKernelError("NONFINITE_JSON")))


def exact(value: Any, keys: set[str], reason: str) -> None:
    need(type(value) is dict and set(value) == keys, reason)


def names(value: Any, reason: str, *, simple=False, ordered=False, declarations=False) -> list[str]:
    need(type(value) is list and all(type(x) is str and x for x in value), reason)
    need(len(value) == len(set(value)), reason + ":DUPLICATE")
    if simple:
        pattern = _DECLARATION if declarations else _MODULE
        need(all(pattern.fullmatch(x) for x in value), reason + ":NAME")
    if ordered:
        need(value == sorted(value), reason + ":ORDER")
    return value


def limits_checked(value: Any) -> dict:
    exact(value, LIMIT_KEYS, "EXPLICIT_LIMITS")
    need(all(type(x) is int and x > 0 for x in value.values()), "POSITIVE_LIMITS")
    need(value["max_record_bytes"] <= value["max_batch_bytes"], "RECORD_OVER_BATCH")
    need(value["max_expression_nodes"] <= value["max_total_expression_nodes"],
         "EXPRESSION_OVER_TOTAL")
    return dict(value)


def query_checked(value: Any) -> dict:
    if type(value) is dict and value.get("schema") == PARENT_DELTA_QUERY_SCHEMA:
        return parent_delta_query_checked(value)
    # V3 changes only declaration wire transport. Its complete V2 query and
    # fixed positional field contract are explicit parts of the query digest.
    if type(value) is dict and value.get("schema") == QUERY_SCHEMA_V3:
        exact(value, {"schema", "mode", "requested_roots", "target_modules", "limits",
                      "import_artifacts", "expected_closure_sha256",
                      "before_snapshot_sha256", "encoding", "wire_encoding"},
              "QUERY_V3_FIELDS")
        wire = value["wire_encoding"]
        exact(wire, {"schema", "declaration_fields"}, "WIRE_ENCODING_FIELDS")
        need(wire["schema"] == COMPACT_ENCODING_SCHEMA
             and type(wire["declaration_fields"]) is list
             and wire["declaration_fields"] == list(COMPACT_DECLARATION_FIELDS),
             "WIRE_ENCODING")
        legacy = {key: item for key, item in value.items() if key != "wire_encoding"}
        legacy["schema"] = QUERY_SCHEMA_V2
        if uses_query_file(value):
            exact(value["encoding"], {"schema", "path"}, "QUERY_FILE_ENCODING_FIELDS")
            _query_file_path(value["encoding"]["path"])
            legacy["encoding"] = {"schema": CHUNK_ENCODING_SCHEMA,
                                  "chunk_characters": CHUNK_CHARACTERS}
        query_checked(legacy)
        return value
    # V2 changes only the source transport. Reuse the complete V1 semantic
    # query contract, with an exact explicit encoding declaration.
    if type(value) is dict and value.get("schema") == QUERY_SCHEMA_V2:
        exact(value, {"schema", "mode", "requested_roots", "target_modules", "limits",
                      "import_artifacts", "expected_closure_sha256",
                      "before_snapshot_sha256", "encoding"}, "QUERY_V2_FIELDS")
        encoding = value["encoding"]
        exact(encoding, {"schema", "chunk_characters"}, "QUERY_ENCODING_FIELDS")
        need(encoding["schema"] == CHUNK_ENCODING_SCHEMA
             and type(encoding["chunk_characters"]) is int
             and encoding["chunk_characters"] == CHUNK_CHARACTERS, "QUERY_ENCODING")
        legacy = {key: item for key, item in value.items() if key != "encoding"}
        legacy["schema"] = QUERY_SCHEMA
        query_checked(legacy)
        return value
    exact(value, {"schema", "mode", "requested_roots", "target_modules", "limits",
                  "import_artifacts", "expected_closure_sha256",
                  "before_snapshot_sha256"}, "QUERY_FIELDS")
    need(value["schema"] == QUERY_SCHEMA and value["mode"] in {"DISCOVER", "REPLAY"},
         "QUERY_SCHEMA_MODE")
    lim = limits_checked(value["limits"])
    roots = names(value["requested_roots"], "ROOTS", simple=True, ordered=True, declarations=True)
    targets = names(value["target_modules"], "TARGETS", simple=True, ordered=True)
    need(0 < len(roots) <= lim["max_declarations"] and targets, "EMPTY_QUERY")
    arts = value["import_artifacts"]
    need(type(arts) is list and 0 < len(arts) <= lim["max_import_modules"],
         "ARTIFACT_MAP_BUDGET")
    mods, paths = [], set()
    for row in arts:
        exact(row, {"module", "olean_parts"}, "ARTIFACT_MAP_ROW")
        need(type(row["module"]) is str and _MODULE.fullmatch(row["module"]),
             "ARTIFACT_MODULE")
        parts = row["olean_parts"]
        need(type(parts) is list and 1 <= len(parts) <= 3
             and all(type(p) is str and p for p in parts), "ARTIFACT_PARTS")
        base = parts[0]
        need(base.endswith(".olean"), "ARTIFACT_OLEAN")
        suffixes = ("", ".server", ".private")[:len(parts)]
        need(parts == [base + suffix for suffix in suffixes], "ARTIFACT_PART_ORDER")
        # The checked suffixes add no separators, and the base ends in .olean.
        # They cannot create or remove a parent component. Check that syntax
        # once; every complete normalized path still receives its alias check.
        no_parent = ".." not in Path(base).parts
        base_key = base.replace("\\", "/").casefold()
        for suffix in suffixes:
            key = base_key + suffix
            need(key not in paths and no_parent, "ARTIFACT_ALIAS")
            paths.add(key)
        mods.append(row["module"])
    need(mods == sorted(set(mods)) and set(targets) <= set(mods), "ARTIFACT_MODULE_ORDER")
    need(len(paths) <= lim["max_regions"], "REGION_MAP_BUDGET")
    for field in ("expected_closure_sha256", "before_snapshot_sha256"):
        needed = value["mode"] == "REPLAY"
        need((_SHA.fullmatch(value[field]) is not None if type(value[field]) is str else False)
             if needed else value[field] is None, "QUERY_REPLAY_BINDING:" + field)
    return value


def query_with_chunked_encoding(query: dict) -> dict:
    """Explicitly opt a checked V1 query into the versioned complete transport.

    No root, artifact, replay binding or logical budget is changed. The V2
    schema and encoding are themselves included in the canonical query digest.
    query_from_setup deliberately continues to produce legacy V1 by default.
    """
    query_checked(query)
    need(query["schema"] == QUERY_SCHEMA, "CHUNKED_UPGRADE_REQUIRES_V1")
    value = {**query, "schema": QUERY_SCHEMA_V2,
             "encoding": {"schema": CHUNK_ENCODING_SCHEMA,
                          "chunk_characters": CHUNK_CHARACTERS}}
    return query_checked(value)


def query_with_compact_wire(query: dict) -> dict:
    """Explicit V2-to-V3 opt-in; retain all semantic inputs and chunk encoding."""
    query_checked(query)
    need(query["schema"] == QUERY_SCHEMA_V2, "COMPACT_UPGRADE_REQUIRES_V2")
    value = {**query, "schema": QUERY_SCHEMA_V3,
             "wire_encoding": {"schema": COMPACT_ENCODING_SCHEMA,
                               "declaration_fields": list(COMPACT_DECLARATION_FIELDS)}}
    return query_checked(value)


def query_with_file_encoding(query: dict, absolute_query_path: str) -> dict:
    """Explicit V3 transport only; the native planner must bind this exact file."""
    query_checked(query)
    need(query["schema"] == QUERY_SCHEMA_V3, "QUERY_FILE_REQUIRES_V3")
    return query_checked({**query, "encoding": {"schema": FILE_ENCODING_SCHEMA,
        "path": _query_file_path(absolute_query_path)}})


def template_path(query: dict) -> str:
    """Select the immutable template by explicit checked wire version."""
    query_checked(query)
    if query["schema"] == PARENT_DELTA_QUERY_SCHEMA:
        return PARENT_DELTA_TEMPLATE
    return LEAN_TEMPLATE_PATHS[1 if query["schema"] == QUERY_SCHEMA_V3 else 0]


def render_target(template_text: str, query: dict) -> str:
    query_checked(query)
    need(template_text.count("__RUN_COMMAND__") == 1, "TEMPLATE_SENTINEL")
    if query["schema"] == PARENT_DELTA_QUERY_SCHEMA:
        return _render_parent_delta(template_text, query)
    compact_marker = 'def wirePrefix := "' + COMPACT_PREFIX + '"'
    need(template_text.count(compact_marker) == (1 if query["schema"] == QUERY_SCHEMA_V3 else 0),
         "TEMPLATE_WIRE_ENCODING")
    if uses_query_file(query):
        # The signed query file is canonical JSON plus one LF. Its original
        # no-write/no-delete handle and complete SHA remain held by native guard.
        size = len(canonical(query)) + 1
        command = ("run_cmd do\n  liftIO <| do\n"
            "    let raw ← IO.FS.readBinFile " + json.dumps(query["encoding"]["path"], ensure_ascii=False) + "\n"
            "    if raw.size != " + str(size) + " || raw[raw.size - 1]! != 10 then\n"
            '      throw <| IO.userError "ANCESTOR_QUERY_FILE_SIZE_OR_LF"\n'
            "    let some queryJson := String.fromUTF8? (raw.extract 0 (raw.size - 1))\n"
            '      | throw <| IO.userError "ANCESTOR_QUERY_FILE_UTF8"\n'
            "    FPG.BoundedAncestor.run queryJson " + json.dumps(digest(query)) + "\n")
        return template_text.replace("__RUN_COMMAND__", command)
    if query["schema"] in {QUERY_SCHEMA_V2, QUERY_SCHEMA_V3}:
        # Split Unicode characters, not UTF-8 bytes or escaped source text.
        # Each independently quoted constant is bounded; String.join restores
        # the entire canonical JSON without an alternate file/search path.
        text = canonical(query).decode("utf-8")
        chunks = [text[i:i + CHUNK_CHARACTERS]
                  for i in range(0, len(text), CHUNK_CHARACTERS)]
        symbols = ["FPGAncestorQueryChunk" + str(i).zfill(4)
                   for i in range(len(chunks))]
        definitions = ["private def " + name + " : String := " +
                       json.dumps(chunk, ensure_ascii=False) + "\n"
                       for name, chunk in zip(symbols, chunks)]
        command = ("".join(definitions) + "\nrun_cmd do\n  liftIO <| "
                   "FPG.BoundedAncestor.run (String.join [" + ", ".join(symbols) +
                   "]) " + json.dumps(digest(query)) + "\n")
        return template_text.replace("__RUN_COMMAND__", command)
    encoded = json.dumps(canonical(query).decode("utf-8"), ensure_ascii=False)
    command = ("run_cmd do\n  liftIO <| FPG.BoundedAncestor.run " + encoded +
               " " + json.dumps(digest(query)) + "\n")
    return template_text.replace("__RUN_COMMAND__", command)

PARENT_DELTA_QUERY_SCHEMA = "BOUNDED_ANCESTOR_PARENT_DELTA_QUERY_V1"
PARENT_DELTA_TEMPLATE = "tools/coordinator/bounded_parent_delta.lean"
PARENT_DELTA_PREFIX = "FPG_PARENT_DELTA_V1 "


def parent_delta_query_checked(value: Any) -> dict:
    exact(value, {"schema", "mode", "requested_roots", "target_modules", "limits",
        "import_artifacts", "expected_closure_sha256", "before_snapshot_sha256",
        "encoding", "wire_encoding", "parent_scope_sha256", "parent_cutoffs"},
        "PARENT_DELTA_QUERY_FIELDS")
    need(value["mode"] == "DELTA" and value["expected_closure_sha256"] is None
         and value["before_snapshot_sha256"] is None, "PARENT_DELTA_MODE")
    legacy = {k: v for k, v in value.items()
              if k not in {"parent_scope_sha256", "parent_cutoffs"}}
    legacy.update(schema=QUERY_SCHEMA_V3, mode="DISCOVER")
    need(not uses_query_file(value), "PARENT_DELTA_CHUNKED_ONLY")
    query_checked(legacy)
    need(type(value["parent_scope_sha256"]) is str
         and _SHA.fullmatch(value["parent_scope_sha256"]), "PARENT_DELTA_SCOPE_DIGEST")
    cuts = value["parent_cutoffs"]
    need(type(cuts) is list and 0 < len(cuts) <= value["limits"]["max_declarations"],
         "PARENT_DELTA_CUT_BUDGET")
    seen, identities = set(), set()
    modules = {r["module"] for r in value["import_artifacts"]}
    for row in cuts:
        exact(row, {"name", "name_components", "module", "kind"}, "PARENT_DELTA_CUT_FIELDS")
        name, parts = row["name"], row["name_components"]
        need(type(name) is str and name and name not in seen, "PARENT_DELTA_CUT_NAME")
        need(type(parts) is list and parts and all(
            (type(p) is str and p) or (type(p) is int and p >= 0) for p in parts),
            "PARENT_DELTA_COMPONENTS")
        key = canonical(parts)
        need(key not in identities and row["module"] in modules
             and row["kind"] in {"axiom", "definition", "theorem", "opaque",
                 "inductive", "constructor", "recursor", "quotient"},
             "PARENT_DELTA_CUT_IDENTITY")
        seen.add(name)
        identities.add(key)
    need(cuts == sorted(cuts, key=lambda r: canonical(r["name_components"])),
         "PARENT_DELTA_CUT_ORDER")
    need(not seen.intersection(value["requested_roots"]), "PARENT_DELTA_ROOT_ALREADY_PAID")
    return value


def parent_delta_query(base: dict, scope_sha256: str, declarations: dict) -> dict:
    query_checked(base)
    need(base["schema"] == QUERY_SCHEMA_V3 and base["mode"] == "DISCOVER",
         "PARENT_DELTA_BASE_QUERY")
    cuts = [{"name": n, "name_components": row["name_components"],
             "module": row["declaring_module"], "kind": row["kind"]}
            for n, row in declarations.items()]
    value = {**base, "schema": PARENT_DELTA_QUERY_SCHEMA, "mode": "DELTA",
             "parent_scope_sha256": scope_sha256,
             "parent_cutoffs": sorted(cuts, key=lambda r: canonical(r["name_components"]))}
    return parent_delta_query_checked(value)

def _render_parent_delta(template_text: str, query: dict) -> str:
    need(template_text.count('def wirePrefix := "' + PARENT_DELTA_PREFIX + '"') == 1,
         "PARENT_DELTA_TEMPLATE")
    text = canonical(query).decode("utf-8")
    chunks = [text[i:i + CHUNK_CHARACTERS] for i in range(0, len(text), CHUNK_CHARACTERS)]
    symbols = ["FPGParentDeltaQueryChunk" + str(i).zfill(4) for i in range(len(chunks))]
    definitions = ["private def " + name + " : String := " +
                   json.dumps(chunk, ensure_ascii=False) + "\n"
                   for name, chunk in zip(symbols, chunks)]
    command = ("".join(definitions) + "\nrun_cmd do\n  liftIO <| "
               "FPG.BoundedParentDelta.run (String.join [" + ", ".join(symbols) +
               "]) " + json.dumps(digest(query)) + "\n")
    return template_text.replace("__RUN_COMMAND__", command)
