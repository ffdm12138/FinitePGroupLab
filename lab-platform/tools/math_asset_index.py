#!/usr/bin/env python3
"""Deterministic navigation derived from the private mathematical source tree.

Reads a finite canonical-source allowlist, FinitePGroups Lean/proof sources and
article source-role metadata. Runs no Lean and does not automatically follow
ledger references. Additional historical source bytes are read only from the
explicit SOURCE_FILES allowlist. Generated row keys are source addresses,
never new canonical IDs.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from urllib.parse import quote
from math_asset_migration import SOURCE_FILES, enrich_navigation, source_contract_fields

REPO_ROOT = Path(__file__).absolute().parents[1]
FIXTURE_BASE = REPO_ROOT / "work/session/FRONTIER-20261113-R6/asset-l1-navigation/fixtures"
OUTPUTS = ("docs/reference/math-asset-index.generated.json", "docs/reference/math-asset-index.generated.md")
LEDGERS = (
    ("docs/registry/base_contracts.json", "base_contract", "asset_id"),
    ("docs/registry/theorems.jsonl", "source_theorem", "theorem_id"),
    ("docs/registry/objects.jsonl", "mathematical_object", "object_id"),
    ("docs/registry/object_gates.jsonl", "object_gate", "object_id"),
    ("docs/registry/findings.jsonl", "finding", "finding_id"),
    ("docs/registry/conjectures.jsonl", "conjecture", "conjecture_id"),
    ("docs/LITERATURE_LEDGER.jsonl", "literature_claim", "claim_id"),
    ("docs/registry/LITERATURE_STOP.jsonl", "literature_stop", "stop_id"),
    ("docs/registry/PROOF_ROUTE_REGISTRY.jsonl", "proof_route", "route_id"),
    ("docs/registry/L28_CASE_LEDGER.jsonl", "historical_case", "claim_id"),
)
LITERATURE_MAIN = "docs/LITERATURE_LEDGER.jsonl"
LITERATURE_MIRROR = "docs/registry/literature_ledger.jsonl"
ARTICLE_TEXT = {
    "article/README.md": "SOURCE_ROLE_DOCUMENTATION",
    "article/finite-p-groups/latex/finite-p-groups.tex": "OCR_TRANSCRIPTION",
    "article/finite-groups-introduction/latex/finite-groups-introduction.tex": "OCR_TRANSCRIPTION",
    "article/metacyclic-maximal-subgroup/source-faithful/main.tex": "SOURCE_FAITHFUL_TRANSCRIPTION",
    "article/metacyclic-maximal-subgroup/candidate-corrected/main.tex": "CANDIDATE_CORRECTION",
    "article/metacyclic-maximal-subgroup/CHANGELOG.md": "TRANSCRIPTION_AND_CORRECTION_HISTORY",
}
FIXED_INPUTS = {p for p, _, _ in LEDGERS} | {LITERATURE_MIRROR} | set(ARTICLE_TEXT) | set(SOURCE_FILES)
REGISTERED_FIELDS = {"lean_decl", "lean_decls", "proof_decl", "source_prop_decl", "lean_fqn", "lean_fqns", "fqn"}
IDENT = r"(?:«[^»\n]+»|[^\W\d][\w']*)"
QUALIFIED = IDENT + r"(?:\." + IDENT + r")*"
FQN_RE = re.compile(r"(?<![\w'])" + IDENT + r"(?:\." + IDENT + r")+(?![\w'])")
PATH_RE = re.compile(r"(?<![\w:/\\])(?:FinitePGroups|article|Research|docs|work|state|archive|tmp|scratch)/[^\s\"'\x60<>|,;)\]}]+")
ID_RE = re.compile(r"(?<![\w-])(?:THESIS|OBJ|FIND|CONJ|LIT|PROOF|STOP)-[A-Za-z0-9_.:-]+")
PROBLEM_RE = re.compile(r"(?<![\w-])P(?:0[1-9]|1[0-5])(?![\w-])")
SENSITIVE_COMPONENT = re.compile(r"(?:^|[._-])(?:private|capture|credentials?|secrets?|auth|lease_token|once)(?:[._-]|$)", re.I)
SENSITIVE_KEY = re.compile(r"(?:^|[/_-])(?:token|secret|password|credential|private|auth)(?:$|[/_-])", re.I)
STATE_KEY = re.compile(r"(?:^|_)(?:status|state|verdict|grade|layer|promotion|trust|exact_match_allowed)(?:$|_)", re.I)
COMMAND_RE = re.compile(r"^\s*(namespace|section|end)(?:\s+(" + QUALIFIED + r"))?\s*$")
DECL_RE = re.compile(
    r"^\s*(?P<mods>(?:(?:private|protected|noncomputable|unsafe|partial|local|scoped)\s+)*)"
    r"(?P<kind>theorem|lemma|def|abbrev|opaque|axiom|structure|class|inductive|instance)\s+(?P<name>" + QUALIFIED + r")")
IMPORT_RE = re.compile(r"^\s*(?:(?:public|private)\s+)?import\s+(.+)$")

class IndexErrorDetail(ValueError):
    """Actionable input/path error; no writes are authorized by it."""

def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def json_bytes(value) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")

def relative_name(name: str) -> str:
    if "\\" in name or ":" in name or "\x00" in name:
        raise IndexErrorDetail("Use a repository-relative POSIX path")
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or str(p) != name or not p.parts:
        raise IndexErrorDetail("Unsafe relative path")
    return name

def private_reference(name: str) -> bool:
    """Classify before target I/O, hashing, copying or public serialization."""
    low = re.split(r"[#?:]", name.replace("\\", "/").lower(), maxsplit=1)[0]
    parts = low.split("/")
    if any(x in {"..", ".coord", ".git", ".lake", ".serena", "vendor", "opensource"} for x in parts):
        return True
    if any(SENSITIVE_COMPONENT.search(x) for x in parts):
        return True
    return low.startswith("work/") and (low.endswith((".py", ".pyw", ".pyi", ".pyc", ".pyo", ".pyz", ".pyzw", ".once", ".pem", ".key")) or "/commands/" in low)

def walk_values(value, pointer=""):
    if isinstance(value, dict):
        for key in sorted(value):
            escaped = str(key).replace("~", "~0").replace("/", "~1")
            yield from walk_values(value[key], pointer + "/" + escaped)
    elif isinstance(value, list):
        for number, item in enumerate(value):
            yield from walk_values(item, pointer + "/" + str(number))
    else:
        yield pointer, value

def field_name(pointer: str) -> str:
    return next((p.replace("~1", "/").replace("~0", "~") for p in reversed(pointer.split("/"))
                 if p and not p.isdigit()), "")

def parse_records(raw: bytes, path: str):
    """Select actual format, retaining JSON pointer or physical JSONL line."""
    text = raw.decode("utf-8-sig")
    try:
        whole = json.loads(text)
    except json.JSONDecodeError:
        rows = []
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise IndexErrorDetail(f"Invalid JSONL record: {path}:{lineno}: {exc.msg}") from exc
            if not isinstance(value, dict):
                raise IndexErrorDetail(f"Expected object record: {path}:{lineno}")
            rows.append(({"kind": "jsonl_line", "line": lineno}, value))
        return "jsonl", rows
    if path.endswith("/base_contracts.json"):
        if not isinstance(whole, dict) or not isinstance(whole.get("assets"), list):
            raise IndexErrorDetail(f"Expected /assets array: {path}")
        rows = [({"kind": "json_pointer", "pointer": f"/assets/{i}"}, row) for i, row in enumerate(whole["assets"])]
    elif isinstance(whole, list):
        rows = [({"kind": "json_pointer", "pointer": f"/{i}"}, row) for i, row in enumerate(whole)]
    elif isinstance(whole, dict):
        rows = [({"kind": "json_pointer", "pointer": ""}, whole)]
    else:
        raise IndexErrorDetail(f"Expected JSON object/array: {path}")
    if any(not isinstance(row, dict) for _, row in rows):
        raise IndexErrorDetail(f"Expected object records: {path}")
    return "json", rows

def locator_text(locator: dict) -> str:
    return str(locator["line"]) if locator["kind"] == "jsonl_line" else locator["pointer"]

def record_key(path: str, locator: dict) -> str:
    kind = "line" if locator["kind"] == "jsonl_line" else "pointer"
    return f"{path}#{kind}:{locator_text(locator)}"

def strip_lean_comments_and_strings(text: str) -> str:
    """Lexical masking preserves physical lines and nested block comments."""
    out, depth, string, i = list(text), 0, False, 0
    while i < len(text):
        pair = text[i:i+2]
        if depth:
            if pair == "/-":
                out[i:i+2] = "  "; depth += 1; i += 2; continue
            if pair == "-/":
                out[i:i+2] = "  "; depth -= 1; i += 2; continue
            if text[i] != "\n": out[i] = " "
            i += 1; continue
        if string:
            if text[i] == "\\" and i + 1 < len(text):
                if text[i] != "\n": out[i] = " "
                if text[i+1] != "\n": out[i+1] = " "
                i += 2; continue
            if text[i] == '"': string = False
            if text[i] != "\n": out[i] = " "
            i += 1; continue
        if pair == "/-":
            out[i:i+2] = "  "; depth = 1; i += 2; continue
        if pair == "--":
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            out[i:end] = " " * (end-i); i = end; continue
        if text[i] == '"':
            string = True; out[i] = " "
        i += 1
    return "".join(out)

def lexical_module(text: str, module: str, path: str):
    imports, declarations, stack = set(), [], []
    for lineno, line in enumerate(strip_lean_comments_and_strings(text).splitlines(), 1):
        found = IMPORT_RE.match(line)
        if found:
            imports.update(re.findall(QUALIFIED, found[1])); continue
        found = COMMAND_RE.match(line)
        if found:
            command, name = found[1], found[2] or ""
            if command in {"namespace", "section"}:
                stack.append((command, name))
            elif stack:
                if name:
                    match = next((i for i in range(len(stack)-1, -1, -1)
                                  if stack[i][1] == name or stack[i][1].split(".")[-1] == name), None)
                    if match is not None: del stack[match:]
                    else: stack.pop()
                else: stack.pop()
            continue
        line = re.sub(r"^\s*(?:@\[[^\]]*\]\s*)+", "", line)
        found = DECL_RE.match(line)
        if not found: continue
        name = found["name"]
        namespace = ".".join(n for command, n in stack if command == "namespace" and n)
        candidate = name[len("_root_."):] if name.startswith("_root_.") else ".".join(x for x in (namespace, name) if x)
        declarations.append({
            "candidate_fqn": candidate, "declared_text": name, "kind": found["kind"],
            "module": module, "path": path, "line": lineno,
            "private_modifier": "private" in found["mods"].split(), "qualification": "LEXICAL_CANDIDATE_ONLY"})
    return sorted(imports), declarations

def closure(start: str, edges: dict[str, list[str]]) -> list[str]:
    visited, pending = set(), [start]
    while pending:
        node = pending.pop()
        if node in visited: continue
        visited.add(node); pending.extend(edges.get(node, []))
    return sorted(visited)

def reference_role(path: str) -> str:
    low = path.lower()
    if "source-faithful/" in low: return "SOURCE_FAITHFUL_TRANSCRIPTION"
    if "candidate-corrected/" in low: return "CANDIDATE_CORRECTION"
    if "semantic" in low or "review" in low: return "REVIEW_REFERENCE_NOT_REVIEWED"
    if any(x in low for x in ("handoff", "validation", "receipt", "build")):
        return "FORMAL_RECEIPT_REFERENCE_NOT_REVALIDATED"
    if low.startswith("article/"): return "SOURCE_REFERENCE_UNVERIFIED"
    return "HISTORICAL_REFERENCE_NOT_REVALIDATED"

class IndexBuilder:
    def __init__(self, root: Path | None = None):
        self.root = (root or REPO_ROOT).absolute()
        if ".." in self.root.parts:
            raise IndexErrorDetail("Parent traversal is forbidden in test roots")
        if self.root != REPO_ROOT:
            try: relative = self.root.relative_to(FIXTURE_BASE)
            except ValueError as exc:
                raise IndexErrorDetail("Test root must be beneath the owned fixtures directory") from exc
            if not relative.parts:
                raise IndexErrorDetail("Use a separate owned fixture subdirectory")
        self._check_components(self.root)
        self.approved: set[str] = set()
        self.bindings: dict[str, dict] = {}
        self.raw: dict[str, bytes] = {}

    @staticmethod
    def _check_components(path: Path):
        for component in [*reversed(path.parents), path]:
            try: meta = component.lstat()
            except FileNotFoundError: continue
            if stat.S_ISLNK(meta.st_mode) or getattr(meta, "st_file_attributes", 0) & 1024:
                raise IndexErrorDetail("Symlink/reparse path rejected before content access")

    def path(self, name: str) -> Path:
        relative_name(name)
        target = self.root / name
        self._check_components(target)
        return target

    def source_allowed(self, name: str) -> bool:
        if private_reference(name): return False
        if name in FIXED_INPUTS or name in {"FinitePGroups.lean", "FinitePGroups.proof.md"}: return True
        return name.startswith("FinitePGroups/") and name.endswith((".lean", ".proof.md"))

    def preflight(self, sources, outputs=OUTPUTS):
        paths = list(sources)
        for name in paths:
            relative_name(name)
            if not self.source_allowed(name):
                raise IndexErrorDetail("Source outside the finite public input policy")
            self.path(name)
        for name in outputs:
            relative_name(name)
            if name not in OUTPUTS:
                raise IndexErrorDetail("Generator may write only its two generated views")
            self.path(name)
        self.approved.update(paths)

    def read(self, name: str) -> bytes:
        if name not in self.approved: raise IndexErrorDetail("Source was not preflighted")
        raw = self.path(name).read_bytes()
        self.raw[name] = raw
        self.bindings[name] = {"path": name, "bytes": len(raw), "sha256": digest(raw)}
        return raw

    def metadata_tree(self, name: str) -> list[dict]:
        """Only a selected Lean/article tree; never traverse a reference target."""
        if name not in {"FinitePGroups", "article", "Research/Handoffs"}: raise IndexErrorDetail("Metadata traversal outside approved trees")
        base = self.path(name)
        if not base.is_dir(): return []
        found, pending = [], [base]
        while pending:
            directory = pending.pop()
            self._check_components(directory)
            with os.scandir(directory) as scan: entries = sorted(scan, key=lambda item: item.name)
            for entry in entries:
                rel = (directory / entry.name).relative_to(self.root).as_posix()
                if private_reference(rel) or entry.name.startswith("."): continue
                meta = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(meta.st_mode) or getattr(meta, "st_file_attributes", 0) & 1024:
                    raise IndexErrorDetail("Symlink/reparse entry rejected before content access")
                if stat.S_ISDIR(meta.st_mode): pending.append(Path(entry.path))
                elif stat.S_ISREG(meta.st_mode): found.append({"path": rel, "bytes": meta.st_size})
        return sorted(found, key=lambda item: item["path"])

    def build(self) -> dict:
        tree = self.metadata_tree("FinitePGroups")
        lean_paths = ["FinitePGroups.lean"] + [p["path"] for p in tree if p["path"].endswith(".lean")]
        note_paths = [str(PurePosixPath(p).with_suffix(".proof.md")) for p in lean_paths]
        note_existing = [p for p in note_paths if self.path(p).is_file()]
        article_meta = self.metadata_tree("article")
        self.article_metadata = article_meta
        history_meta = self.metadata_tree("Research/Handoffs")
        self.history_metadata = history_meta
        self.note_path_set = set(note_existing)
        article_existing = [p for p in ARTICLE_TEXT if self.path(p).is_file()]
        extra_existing = [p for p in SOURCE_FILES if self.path(p).is_file()]
        self.extra_source_path_set = set(extra_existing)
        inputs = sorted({p for p, _, _ in LEDGERS} | {LITERATURE_MIRROR} | set(lean_paths) | set(note_existing) | set(article_existing) | set(extra_existing))
        self.preflight(inputs)
        for name in inputs: self.read(name)
        modules, declarations = [], []
        for path in sorted(lean_paths):
            module = path[:-5].replace("/", ".")
            imports, candidates = lexical_module(self.raw[path].decode("utf-8-sig"), module, path)
            note = str(PurePosixPath(path).with_suffix(".proof.md"))
            modules.append({
                "module": module, "path": path, "source_sha256": self.bindings[path]["sha256"],
                "source_bytes": len(self.raw[path]), "imports": imports,
                "proof_note": {"path": note, "state": "PRESENT_UNREVIEWED" if note in self.raw else "DEBT_MISSING",
                               "sha256": self.bindings.get(note, {}).get("sha256"), "complete_natural_proof_verified": False},
                "canonical_record_keys": [], "registered_fqn_texts": [],
                "lexical_declaration_count": len(candidates), "qualification": "SOURCE_NAVIGATION_ONLY"})
            declarations.extend(candidates)
        module_map = {m["module"]: m for m in modules}
        path_map = {m["path"]: m["module"] for m in modules}
        edges, reverse = {}, {m: [] for m in module_map}
        for module, entry in module_map.items():
            local = sorted(x for x in entry["imports"] if x in module_map)
            edges[module] = local; entry["parents"] = local
            entry["unresolved_local_imports"] = sorted(x for x in entry["imports"] if (x == "FinitePGroups" or x.startswith("FinitePGroups.")) and x not in module_map)
            entry["external_imports"] = sorted(x for x in entry["imports"] if x not in module_map and x not in entry["unresolved_local_imports"])
            for parent in local: reverse[parent].append(module)
        reached = set(closure("FinitePGroups", edges))
        for module, entry in module_map.items():
            entry["root_reachable"] = module in reached
            entry["root_qualification"] = "IN_ROOT_IMPORT_CLOSURE" if module in reached else "DEBT_ROOT_UNREACHED_QUALIFICATION"
            entry["consumers"] = sorted(reverse[module])
            entry["transitive_parents"] = [x for x in closure(module, edges) if x != module]
            entry["transitive_consumers"] = [x for x in closure(module, reverse) if x != module]
        by_candidate = defaultdict(list)
        for candidate in declarations: by_candidate[candidate["candidate_fqn"]].append(candidate)
        records, registered, by_id, duplicate = [], defaultdict(list), defaultdict(list), defaultdict(list)
        for path, kind, id_field in LEDGERS:
            form, rows = parse_records(self.raw[path], path)
            self.bindings[path].update(actual_format=form, record_count=len(rows), canonical_kind=kind)
            for locator, original in rows:
                cid = original.get(id_field)
                if not isinstance(cid, str) or not cid: raise IndexErrorDetail(f"Missing existing {id_field}: {record_key(path, locator)}")
                key = record_key(path, locator)
                states, identities, reg_mentions, sha_mentions = [], [], [], []
                paths, fqn_mentions, id_mentions, problems = set(), set(), set(), set()
                path_mentions = defaultdict(set)
                omitted = 0
                for pointer, value in walk_values(original):
                    field = field_name(pointer)
                    if SENSITIVE_KEY.search(pointer): continue
                    if STATE_KEY.search(pointer.replace("/", "_")) and (not isinstance(value, str) or not private_reference(value)):
                        states.append({"field_pointer": pointer, "value": value})
                    if field.lower() in {"asset_id", "problem_id", "source_id"} and isinstance(value, str):
                        identities.append({"field_pointer": pointer, "field": field, "value": value})
                    if not isinstance(value, str): continue
                    sha_mentions.extend({"field_pointer":pointer,"sha256":h} for h in sorted(set(re.findall(r"\b[0-9a-f]{64}\b",value))))
                    fqn_mentions.update(x for x in FQN_RE.findall(value) if x.startswith("FinitePGroups."))
                    id_mentions.update(x.rstrip(".:") for x in ID_RE.findall(value))
                    problems.update(PROBLEM_RE.findall(value))
                    for rawpath in PATH_RE.findall(value.replace("\\", "/")):
                        original_ref = rawpath.rstrip(".:")
                        if private_reference(original_ref):
                            omitted += 1
                        else:
                            ref = re.split(r"[#?:]", original_ref, maxsplit=1)[0]
                            paths.add(ref)
                            path_mentions[ref].add(original_ref)
                    if field.lower() in REGISTERED_FIELDS:
                        for fqn in sorted(set(FQN_RE.findall(value))):
                            registered[fqn].append({"record_key": key, "canonical_id": cid, "ledger_path": path,
                                                   "record_locator": locator, "field_pointer": pointer})
                            reg_mentions.append({"text": fqn, "field_pointer": pointer})
                roles = []
                counterexample = original.get("counterexample")
                has_counterexample = bool(counterexample) and (not isinstance(counterexample, str) or counterexample.strip().upper() not in {"NONE", "NO", "N/A", "NA", "NULL", "-", "无", "无反例"})
                if has_counterexample or re.search(r"\b(?:REFUTED|COUNTEREXAMPLE|NEGATIVE_RESULT)\b", json.dumps(original, ensure_ascii=False), re.I):
                    roles.append("NEGATIVE_OR_COUNTEREXAMPLE_RECORD_CANDIDATE_NOT_REVIEWED")
                associated = {path_map[p] for p in paths if p in path_map}
                associated.update(x for x in fqn_mentions if x in module_map)
                for mention in reg_mentions: associated.update(x["module"] for x in by_candidate.get(mention["text"], []))
                record = {
                    "record_key": key, "ledger_path": path, "ledger_sha256": self.bindings[path]["sha256"],
                    "actual_format": form, "record_locator": locator, "canonical_id": cid, "canonical_id_field": id_field,
                    "kind": kind, "original_status_fields": states, "explicit_identity_fields": identities,
                    "registered_fqn_mentions": reg_mentions, "recorded_sha256_mentions": sha_mentions, "modules": sorted(associated),
                    "references": {
                        "paths": [{"path": p, "original_reference_texts": sorted(path_mentions[p]), "role": reference_role(p), "access": "METADATA_REFERENCE_ONLY_TARGET_NOT_OPENED"} for p in sorted(paths)],
                        "fqn_text_mentions": sorted(fqn_mentions), "id_text_mentions": sorted(id_mentions),
                        "problem_text_mentions": sorted(problems), "private_reference_occurrences_omitted": omitted},
                    "source_contract_fields": source_contract_fields(original),
                    "evidence_roles": roles, "authority": "Original record owns status; this source address is derived navigation."}
                if path == "docs/registry/L28_CASE_LEDGER.jsonl" and locator == {"kind": "json_pointer", "pointer": ""}:
                    record["legacy_navigation_locator"] = {
                        "reported_text": "/",
                        "role": "HISTORICAL_L0_DISPLAY_LABEL_NOT_RFC6901_POINTER",
                        "actual_json_pointer": "",
                        "explanation": "The L0 report displayed the whole JSON object as '/'. An actual JSON Pointer '/' selects an empty-name member; the whole object is addressed by ''.",
                        "provenance_path": "work/session/FRONTIER-20261113-R6/repository-asset-inventory/CANONICAL_NAVIGATION_02.jsonl",
                        "provenance_sha256": "425ace57e7c8c65e4cbef4a523d351e3f00e114ed9e01e55c354c260c6e58506",
                        "historical_ledger_sha256": "8559634f188b4af73e251f620ac5b7521f820a723318f5c8c0ed8997e12709ba",
                        "current_ledger_matches_historical": self.bindings[path]["sha256"] == "8559634f188b4af73e251f620ac5b7521f820a723318f5c8c0ed8997e12709ba",
                        "provenance_access": "Historical citation only; normal regeneration does not open this snapshot.",
                    }
                records.append(record); by_id[cid].append(key); duplicate[(path,cid)].append(key)
                for module in associated: module_map[module]["canonical_record_keys"].append(key)
        records.sort(key=lambda r: (r["ledger_path"], r["record_locator"].get("line", 0), r["record_locator"].get("pointer", "")))
        record_map = {r["record_key"]: r for r in records}
        fqns = []
        for fqn, refs in sorted(registered.items()):
            matches = by_candidate.get(fqn, [])
            fqns.append({
                "registered_fqn_text": fqn, "registry_references": refs, "lexical_declaration_candidates": matches,
                "status": "LEXICAL_CANDIDATE_MATCH_ONLY" if matches else "DEBT_NO_LEXICAL_MATCH",
                "elaborated_or_kernel_verified": False,
                "unresolved_meaning": "A lexical miss does not establish that a Lean constant is absent."})
            for candidate in matches: module_map[candidate["module"]]["registered_fqn_texts"].append(fqn)
        project_fqns = [f for f in fqns if f["registered_fqn_text"].startswith("FinitePGroups.")]
        other_fqns = [f for f in fqns if not f["registered_fqn_text"].startswith("FinitePGroups.")]
        for f in other_fqns:
            f["scope"] = "OTHER_REGISTERED_NAMESPACE_TEXT_NOT_PROJECT_FQN"
        for entry in modules:
            entry["canonical_record_keys"] = sorted(set(entry["canonical_record_keys"]))
            entry["registered_fqn_texts"] = sorted(set(entry["registered_fqn_texts"]))
            identity = defaultdict(set)
            for key in entry["canonical_record_keys"]:
                for value in record_map[key]["explicit_identity_fields"]: identity[value["field"].lower()].add(value["value"])
            entry["canonical_identity"] = {field: {"values": sorted(identity[field]),
                "state": "OBSERVED_LINKED_RECORD_FIELD_NOT_OWNERSHIP_CERTIFIED" if identity[field] else "DEBT_NOT_IDENTIFIED",
                "ownership_status": "DEBT_MODULE_OWNERSHIP_NOT_VERIFIED"}
                for field in ("asset_id", "problem_id", "source_id")}
        main_hash, mirror_hash = digest(self.raw[LITERATURE_MAIN]), digest(self.raw[LITERATURE_MIRROR])
        if self.raw[LITERATURE_MAIN] != self.raw[LITERATURE_MIRROR]:
            raise IndexErrorDetail("Literature canonical/mirror byte mismatch; do not overwrite either ledger")
        mirror_format, mirror_rows = parse_records(self.raw[LITERATURE_MIRROR], LITERATURE_MIRROR)
        self.bindings[LITERATURE_MIRROR].update(actual_format=mirror_format, record_count=len(mirror_rows), role="TRANSACTION_MAINTAINED_MIRROR")
        sources = []
        for item in article_meta:
            path, suffix = item["path"], PurePosixPath(item["path"]).suffix.lower()
            role = ARTICLE_TEXT.get(path)
            if role is None:
                role = ("OCR_FORMULA_CROP_NOT_PAGE_SCAN" if suffix in {".jpg", ".jpeg", ".png"} else
                        "ARCHIVE_CONTAINER_UNOPENED" if suffix in {".zip", ".7z", ".tar", ".gz"} else
                        "PDF_METADATA_CANDIDATE_UNVERIFIED" if suffix == ".pdf" else "SOURCE_AREA_METADATA_HOLD")
            sources.append({**item, "role": role, "sha256": self.bindings.get(path, {}).get("sha256"),
                            "access": "BOUND_PUBLIC_TEXT" if path in self.raw else "METADATA_ONLY_NOT_OPENED",
                            "source_id": None, "source_identity_status": "DEBT_SOURCE_ID_UNVERIFIED",
                            "original_page_verification": "NOT_PERFORMED", "copyright_release": "NOT_ESTABLISHED"})
        for path, role in ARTICLE_TEXT.items():
            if path not in {x["path"] for x in sources}:
                sources.append({"path": path, "role": role, "access": "MISSING_EXPECTED_SOURCE", "source_identity_status": "DEBT_SOURCE_MISSING"})
        groups = [{"ledger_path": path, "canonical_id": cid, "record_keys": keys,
                   "record_locators": [record_map[k]["record_locator"] for k in keys],
                   "state": "DEBT_DUPLICATE_ID_REVIEW_ALL_OCCURRENCES_RETAINED"}
                  for (path,cid), keys in sorted(duplicate.items()) if len(keys)>1]
        result = {
            "schema": "MATHEMATICAL_ASSET_NAVIGATION_V1", "generator": "tools/math_asset_index.py",
            "authority": "Deterministic read-only-derived navigation, not a second truth ledger.",
            "qualifications": {
                "mathematical_proof_kind": "NONE", "discharged_obligations": [],
                "lexical_parser": "Line-oriented declarations with nested-comment/string masking; incomplete for macros, aliases, constructors and elaborated/private names.",
                "root_unreached": "Qualification debt, not failure/nonexistence; no imports are added.",
                "proof_notes": "Presence is not proof completeness; missing adjacent notes remain explicit.",
                "historical_references": "Unselected historical references and their original statuses are metadata; their targets are not opened. Only the explicit SOURCE_FILES allowlist is read and byte-bound, as identified in migration_navigation source catalogs.",
                "source_debt": "OCR/corrections/formula crops are not verified original PDF/page scans.",
                "remaining": ["Complete proof-note authoring", "Qualified same-version L2 baseline", "Independent mathematical L3", "Original-source verification", "Main structural acceptance", "L6 cleanup", "L7 recovery"]},
            "summary": {
                "module_count": len(modules), "root_closure_count": len(reached), "root_unreached_count": len(modules)-len(reached),
                "missing_proof_notes": sum(m["proof_note"]["state"]=="DEBT_MISSING" for m in modules),
                "canonical_record_count": len(records), "unique_canonical_ids": len(by_id),
                "duplicate_same_ledger_id_groups": len(groups), "registered_fqn_count": len(project_fqns),
                "additional_registered_fqn_text_count": len(other_fqns),
                "registered_fqns_with_lexical_candidates": sum(bool(f["lexical_declaration_candidates"]) for f in project_fqns),
                "registered_fqns_without_lexical_candidates": sum(not f["lexical_declaration_candidates"] for f in project_fqns),
                "lexical_declaration_candidates": len(declarations),
                "unresolved_local_import_count": sum(len(m["unresolved_local_imports"]) for m in modules),
                "article_role_counts": dict(sorted(Counter(s["role"] for s in sources).items()))},
            "source_bindings": sorted(self.bindings.values(),key=lambda b:b["path"]),
            "literature_relation": {"canonical_path": LITERATURE_MAIN, "mirror_path": LITERATURE_MIRROR,
                                    "canonical_sha256": main_hash, "mirror_sha256": mirror_hash,
                                    "byte_equal": True, "mirror_counted_as_canonical_records": False},
            "modules": modules, "canonical_records": records, "canonical_id_index": dict(sorted(by_id.items())),
            "duplicate_id_groups": groups, "registered_fqns": project_fqns, "additional_registered_fqn_texts": other_fqns,
            "lexical_declaration_candidates": declarations, "source_roles": sorted(sources,key=lambda s:s["path"])}
        enrich_navigation(result, self.raw, self.bindings, strip_lean_comments_and_strings, history_meta)
        return result

    def verify_unchanged(self):
        for path, expected in sorted(self.bindings.items()):
            if digest(self.path(path).read_bytes()) != expected["sha256"]:
                raise IndexErrorDetail(f"Source changed during generation; retry against a stable input: {path}")
        if self.metadata_tree("Research/Handoffs") != self.history_metadata:
            raise IndexErrorDetail("Historical handoff metadata changed during generation")
        if self.metadata_tree("article") != self.article_metadata:
            raise IndexErrorDetail("Article metadata changed during generation")
        if {p for p in SOURCE_FILES if self.path(p).is_file()} != self.extra_source_path_set:
            raise IndexErrorDetail("Source archive set changed during generation")
        current = {"FinitePGroups.lean"} | {p["path"] for p in self.metadata_tree("FinitePGroups") if p["path"].endswith(".lean")}
        notes = {str(PurePosixPath(p).with_suffix(".proof.md")) for p in current}
        if {p for p in notes if self.path(p).is_file()} != self.note_path_set:
            raise IndexErrorDetail("Adjacent proof-note set changed during generation")
        if current != {p for p in self.bindings if p.endswith(".lean")}:
            raise IndexErrorDetail("Module set changed during generation")

def md_link(path: str, label: str) -> str:
    return f"[{label}](../../{quote(path, safe='/._-')})"

def render_markdown(index: dict) -> bytes:
    s = index["summary"]
    lines = [
        "# 数学资产生成导航", "",
        "> 由 `python tools/math_asset_index.py --write` 从当前原源重生成；不要手改。",
        "> 这是路径、原记录和词法声明的导航。原账本持有状态，Lean 内核、独立语义和 Main 验收另有证据门。", "",
        "[返回资产入口](repository-asset-locator.md) · [完整 JSON 导航](math-asset-index.generated.json)", "",
        "## 查询与校验", "", "```text",
        "python tools/math_asset_index.py --lookup THESIS-L2.8",
        "python tools/math_asset_index.py --lookup FinitePGroups.FrontierR4.DerivationInnerH1",
        "python tools/math_asset_index.py --lookup FinitePGroups.paperComm",
        "python tools/math_asset_index.py --lookup article/metacyclic-maximal-subgroup/source-faithful/main.tex",
        "python tools/math_asset_index.py --check", "python tools/math_asset_index.py --write", "```", "",
        "查询实时重解析原源且只读；精确匹配优先，也支持子串。结果给原账本、物理 JSONL 行或 JSON pointer、原文件 SHA、模块父/消费者及欠账。"
        "生成器只写本 Markdown 和配套 JSON；读取固定输入及 SOURCE_FILES 明列的选定原件并绑定字节，不跟随其余历史引用目标，不运行 Lean/Lake。", "",
        "[全树逐模块原句/声明/债务入口](../../FinitePGroups/SourceMap.md) · [PDF、自然稿及43附件](source-materials.generated.md)", "",
        "## 来源导航覆盖与数学证明分开计数", "",
        "相邻文件存在不表示自然证明完成。完整分母/角色见单树入口："
        "现有自然说明保留，标记为来源/债务的页仅逐项提供原S或其缺口、源码声明及父消费者资料；"
        "纯import/调查命令源不虚造独立定理。旧missing_proof_notes字段只计文件缺项，不计尚欠自然证明的数量。", "",
        "## 当前输入的结构分母", "",
        "| 项目 | 数量 | 含义 |", "| --- | ---: | --- |",
        f"| 生产模块（含根） | {s['module_count']} | 每个实际 Lean 路径各一行 |",
        f"| 根传递闭包 / 根未到达 | {s['root_closure_count']} / {s['root_unreached_count']} | 未到达仅表示资格待核，没有自动新增 import |",
        f"| 缺邻近 proof-note | {s['missing_proof_notes']} | 不代表历史手工证明不存在 |",
        f"| 原 canonical 记录 / 不同原 ID | {s['canonical_record_count']} / {s['unique_canonical_ids']} | JSONL 物理行与 JSON pointer 分别保留 |",
        f"| 同账本重复 ID 组 | {s['duplicate_same_ledger_id_groups']} | 所有 locator 保留，未合并/覆写 |",
        f"| 原登记项目 FQN | {s['registered_fqn_count']} | FinitePGroups.* 文本，不是内核资格 |",
        f"| 另存其他命名空间登记文本 | {s['additional_registered_fqn_text_count']} | 原字段原样保留，不混入项目 FQN 分母 |",
        f"| 有词法候选 / 无词法匹配 | {s['registered_fqns_with_lexical_candidates']} / {s['registered_fqns_without_lexical_candidates']} | 无词法匹配不表示常量不存在 |",
        f"| 词法声明候选 | {s['lexical_declaration_candidates']} | 非 elaborated FQN、非 axioms 或 proof-term 证明 |", "",
        "完整自然证明、同版合格全树基线、独立数学语义、原件逐页核验及 Main L5 仍须分别支付；本生成任务不关闭数学义务。", "",
        "## 原账本与定位", "",
        "| 原路径 | 实际格式 | 原记录数 | SHA256 |", "| --- | --- | ---: | --- |"]
    for b in index["source_bindings"]:
        if "canonical_kind" in b:
            lines.append(f"| {md_link(b['path'], b['path'])} | {b['actual_format']} | {b['record_count']} | `{b['sha256']}` |")
    lines += [
        "",
        "`docs/LITERATURE_LEDGER.jsonl` 是文献主文件；`docs/registry/literature_ledger.jsonl` 是事务维护的镜像。"
        "本次字节相等，镜像不重复计作 canonical 记录，也不属于删除候选。",
        "`L28_CASE_LEDGER.jsonl` 实际为单 JSON 对象，其根 pointer 为空字符串；L0 导航曾用显示标签 `/`，JSON 中的 `legacy_navigation_locator` 保留该原标签、源 SHA 和区别解释（RFC 6901 的 `/` 本意为取空键成员，不是根）；"
        "`base_contracts.json` 的记录在 `/assets/N`。JSONL 行号包含空行和注释行造成的偏移。", "",
        "### 同账本重复 ID：完整保留的原定位", "",
        "| 原 ID | 原账本 | 原定位 |", "| --- | --- | --- |"]
    for group in index["duplicate_id_groups"]:
        locs = ", ".join(("line " + str(l["line"])) if l["kind"]=="jsonl_line" else "pointer " + repr(l["pointer"]) for l in group["record_locators"])
        lines.append(f"| `{group['canonical_id']}` | `{group['ledger_path']}` | {locs} |")
    lines += ["", "## 来源角色", "", "| 角色 | 当前条目数 |", "| --- | ---: |"]
    for role, count in s["article_role_counts"].items(): lines.append(f"| `{role}` | {count} |")
    lines += ["", "| 公开文本 | 角色 |", "| --- | --- |"]
    for source in index["source_roles"]:
        if source["access"]=="BOUND_PUBLIC_TEXT":
            lines.append(f"| {md_link(source['path'],source['path'])} | `{source['role']}` |")
    lines += [
        "",
        "article/ 中的公式裁图不是原始页面扫描；该目录的 ZIP/PDF 候选仅目录元数据，未打开、未解包、未哈希。"
        "source-faithful 转录与 candidate-corrected 修订分开保留，原件身份、SOURCE_ID 与版权发布均未因此确证。",
        "反例、独审、历史 handoff/Build 路径来自原记录，保留角色与来源定位，不能凭标题认定完整自然证明或当前认证。", "",
        "## 实际原件与现有相邻说明", "",
        "LF00–03 的原目录 PDF、历史 source handoff 和后见 Wen1 PDF 已做当前字节绑定；"
        "文件存在与 SHA 不等于重新核对原文页码、解除分类外部债或取得当前数学资格。"
        "实际 source roles、完整版本/定位和既有 canonical ID 见 JSON 的 migration_navigation；"
        "全部历史 thesis 来源按43条 THESIS-* 与一条 EXT-WEN1-TH11 分列，后加 Scalar 行不混入44分母。", "",
        "| 原 canonical ID | 现存源路径 | 角色 / 定位 | 当前 SHA256 |", "| --- | --- | --- | --- |"]
    for source in index.get("migration_navigation", {}).get("source_catalog", []):
        binding = source.get("binding") or {}
        lines.append(f"| `{source['canonical_id']}` | {md_link(source['path'],source['path'])} | {source['role']} / {source['locator']} | `{binding.get('sha256', 'DEBT_SOURCE_MISSING')}` |")
    lines += ["",
        "相邻 proof-note 的 ASSET 标签只连回已有 ID；旧未登记标签另列，不创建数学记录。"
        "每份文档的具体范围、父前提及尚未付义务仍需阅读；presence 不表示完整 proof 或 L2/L3/L4。", "",
        "## 全部当前模块", "",
        "用上方 `--lookup <module>` 读取完整父依赖、直接/传递消费者、原 canonical pointers、原登记 FQN 和明确身份欠账。"
        "表中父/消费者均指源码 import 图；不是完整数学依赖或消费者认证。", "",
        "| 模块 / 实际源码 | SHA256 前12位 | 根闭包 | 邻近 proof-note | 父 / 直接消费者 | 原记录数 |",
        "| --- | --- | --- | --- | ---: | ---: |"]
    for m in index["modules"]:
        proof = md_link(m["proof_note"]["path"],"存在，未审") if m["proof_note"]["state"]=="PRESENT_UNREVIEWED" else "DEBT_MISSING"
        lines.append(f"| {md_link(m['path'],m['module'])} | `{m['source_sha256'][:12]}` | "
                     f"{'到达' if m['root_reachable'] else '未到达，资格欠账'} | {proof} | "
                     f"{len(m['parents'])} / {len(m['consumers'])} | {len(m['canonical_record_keys'])} |")
    lines += ["", "生成结果可丢弃并从原源重建；不授予任何源/registry/运行态修改、迁移、清理或发布权限。", ""]
    return "\n".join(lines).encode("utf-8")

def lookup(index: dict, query: str, limit: int = 30) -> dict:
    candidates = []
    for row in index["canonical_records"]:
        keys = [row["canonical_id"], row["ledger_path"], row["record_key"]]
        keys += row["references"]["problem_text_mentions"]
        keys += [x["value"] for x in row["explicit_identity_fields"]]
        keys += row.get("bound_source_paths", []) + row.get("adjacent_note_paths", [])
        keys += [ref["path"] for ref in row["references"]["paths"]]
        candidates.append(("canonical_record", row, keys))
    for row in index["modules"]:
        candidates.append(("module", row, [row["module"], row["path"], row["proof_note"]["path"]]))
    for row in index["registered_fqns"]:
        candidates.append(("registered_fqn", row, [row["registered_fqn_text"]]))
    for row in index["additional_registered_fqn_texts"]:
        candidates.append(("additional_registered_namespace_text", row, [row["registered_fqn_text"]]))
    for row in index["lexical_declaration_candidates"]:
        candidates.append(("lexical_declaration_candidate", row, [row["candidate_fqn"]]))
    for row in index["source_roles"]:
        candidates.append(("source_role", row, [row["path"]]))
    for row in index.get("migration_navigation", {}).get("source_catalog", []):
        candidates.append(("bound_source_role", row, [row["path"], row["canonical_id"]]))
    document_nav=index.get("migration_navigation",{}).get("source_document_navigation",{})
    for row in document_nav.get("selected_documents",[]):
        keys=[row["path"]]+row.get("recorded_source_ids",[])+[h["text"] for h in row.get("headings",[])]
        candidates.append(("selected_historical_source",row,keys))
    for row in document_nav.get("historical_handoff_metadata",[]):
        candidates.append(("historical_handoff_metadata",row,[row["path"]]))
    for row in document_nav.get("historical_exact_appendices",{}).get("sources",[]):
        candidates.append(("historical_exact_appendix",row,[row["id"],row["source_path"],row["appendix_path"]]))
    exact = [(kind,row) for kind,row,keys in candidates if query in keys]
    matches = exact or [(kind,row) for kind,row,keys in candidates if any(query.casefold() in k.casefold() for k in keys)]
    return {"query":query, "match_mode":"exact" if exact else "substring",
            "total_matches":len(matches), "returned":min(limit,len(matches)), "read_only":True,
            "results":[{"kind":kind,"value":row} for kind,row in matches[:limit]],
            "qualification":"Navigation only; original record status is not re-certified."}

def run(mode: str, *, root: Path | None = None, query="", limit=30) -> tuple[int, dict]:
    builder = IndexBuilder(root)
    index = builder.build()
    builder.verify_unchanged()
    if mode == "lookup": return 0, lookup(index, query, limit)
    rendered = {OUTPUTS[0]:json_bytes(index), OUTPUTS[1]:render_markdown(index)}
    if mode == "write":
        for name, raw in rendered.items():
            path = builder.path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        return 0, {"result":"GENERATED", "summary":index["summary"],
                   "outputs":[{"path":name,"bytes":len(raw),"sha256":digest(raw)} for name,raw in rendered.items()]}
    stale = []
    for name, raw in rendered.items():
        path = builder.path(name)
        if not path.is_file() or path.read_bytes()!=raw: stale.append(name)
    return int(bool(stale)), {"result":"STALE" if stale else "CURRENT", "stale_paths":stale,
                             "summary":index["summary"],"read_only":True}

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--write", action="store_true", help="Regenerate only the two fixed navigation outputs")
    modes.add_argument("--check", action="store_true", help="Read-only exact deterministic comparison (default)")
    modes.add_argument("--lookup", metavar="ID_MODULE_FQN_OR_PATH", help="Read-only live source lookup")
    parser.add_argument("--limit", type=int, default=30, help="Maximum lookup rows; total match count is always reported")
    args=parser.parse_args(argv)
    if args.limit < 1: parser.error("--limit must be positive")
    try:
        code,result=run("lookup" if args.lookup is not None else "write" if args.write else "check", query=args.lookup or "",limit=args.limit)
    except (IndexErrorDetail,OSError,UnicodeError) as exc:
        print(json.dumps({"result":"ERROR","error":str(exc)},ensure_ascii=False),file=sys.stderr)
        return 2
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return code

if __name__=="__main__":
    raise SystemExit(main())
