#!/usr/bin/env python3
"""Read-only, exhaustive Lean SOURCE inventory. Never a kernel/completion gate.

Reuse the repository's nested-comment lexer from basis_inventory.py. This tool
writes only --out; it never calls Lean/Lake, edits a registry, or awards a grade.
Declaration names/signatures and reference edges are lexical candidates. Lean's
elaborated environment remains authoritative for actual names and dependencies.
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

SCHEMA = "FULL_LEAN_SOURCE_AUDIT_V1"
MODIFIERS = r"noncomputable|protected|private|scoped|unsafe|partial|nonrec|public|meta|local"
KINDS = r"theorem|lemma|def|structure|inductive|class|abbrev|axiom|opaque|instance|example"
IDENT = r"(?:«[^»\n]+»|[\w'!?]+)"
NAME = IDENT + r"(?:\." + IDENT + r")*"
DECL = re.compile(
    r"^[ \t]*(?P<attrs>(?:@\[[^\n]*?\][ \t]*)*)"
    r"(?P<mods>(?:(?:" + MODIFIERS + r")[ \t]+)*)"
    r"(?P<kind>" + KINDS + r")\b(?P<tail>[^\n]*)", re.M)
OTHER_COMMAND = re.compile(
    r"^[ \t]*(?:namespace\b|section\b|end\b|variable\b|universe\b|"
    r"open\b|export\b|attribute\b|set_option\b|include\b|omit\b|"
    r"notation\b|infix[^\s]*\b|prefix\b|postfix\b|syntax\b|macro\b|"
    r"elab\b|run_cmd\b|#\w+\b|@\[|(?:public\s+)?import\b)", re.M)
SCOPE_COMMAND = re.compile(r"^[ \t]*(namespace|section|end)(?:[ \t]+(" + NAME + r"))?[ \t]*$", re.M)
TOKENS = re.compile(NAME)
TRUST_PATTERNS = {
    "unfinished_proof": r"\b(?:sorry|admit|sorryAx)\b",
    "custom_axiom_syntax": r"\baxiom\b",
    "unsafe_syntax": r"\bunsafe\b",
    "opaque_syntax_review": r"\bopaque\b",
    "native_decision": r"\bnative_decide\b|\bdecide\s*\+native\b",
    "alternate_implementation": r"\bimplemented_by\b|\bextern\b",
    "kernel_check_bypass": r"debug\.skipKernelTC|\bLean\.trustCompiler\b|\bLean\.ofReduceBool\b",
    "dynamic_elaboration_review": r"\b(?:elab|macro|run_cmd|run_tac)\b",
    "noncomputable_informational": r"\bnoncomputable\b",
}
KEYWORDS = set(("theorem lemma def abbrev instance example structure inductive class axiom opaque "
    "by fun let letI have haveI exact apply refine intro intros obtain rcases cases case "
    "simp simpa rw rfl calc if then else match with in at of is do for "
    "True False Prop Sort Type Nat Int Group Finite Fintype Fact "
    "assumption trivial constructor left right classical infer_instance end "
    "Set Subgroup Typeclass Quotation this").split())


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump(path: Path, data) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def dump_lines(path: Path, rows) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def load_lexer(root: Path):
    path = root / "tools/coordinator/basis_inventory.py"
    if not path.is_file():
        raise RuntimeError(f"Required existing lexer missing: {path}")
    spec = importlib.util.spec_from_file_location("audit_basis_inventory", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module, digest(path.read_bytes())


def line_starts(text: str) -> list[int]:
    return [0] + [m.end() for m in re.finditer("\n", text)]


def at_line(starts: list[int], position: int) -> int:
    return bisect.bisect_right(starts, position)


def top_level_positions(text: str):
    """Balanced bracket positions; purely lexical, including dependent let types."""
    closing = {"(": ")", "{": "}", "[": "]", "⦃": "⦄"}
    stack = []
    for index, char in enumerate(text):
        if not stack:
            yield index
        if char in closing:
            stack.append(closing[char])
        elif stack and char == stack[-1]:
            stack.pop()


def split_signature(chunk: str):
    top = set(top_level_positions(chunk))
    assignment = next((i for i in range(len(chunk) - 1)
                       if i in top and chunk[i:i + 2] == ":="), None)
    before = chunk if assignment is None else chunk[:assignment]
    colon = next((i for i, c in enumerate(before)
                  if c == ":" and i in top and before[i:i + 2] != ":="), None)
    binders = before if colon is None else before[:colon]
    target = "" if colon is None else before[colon + 1:].strip()
    return before.strip(), binders.strip(), target, "" if assignment is None else chunk[assignment + 2:].strip()


def bracket_binders(text: str):
    closing = {"(": ")", "{": "}", "[": "]", "⦃": "⦄"}
    result = []
    i = 0
    while i < len(text):
        if text[i] not in closing:
            i += 1
            continue
        start = i
        stack = [closing[text[i]]]
        i += 1
        while i < len(text) and stack:
            if text[i] in closing:
                stack.append(closing[text[i]])
            elif text[i] == stack[-1]:
                stack.pop()
            i += 1
        raw = text[start:i]
        inner = raw[1:-1]
        colon = next((j for j in top_level_positions(inner) if inner[j] == ":"), None)
        result.append({"raw": raw, "names": [] if colon is None else inner[:colon].split(),
                       "type": inner if colon is None else inner[colon + 1:].strip()})
    return result


def normalize(text: str) -> str:
    return re.sub(r"\s+", "", text)


def parse_declarations(source: str, code: str, rel: str, module: str):
    starts = line_starts(code)
    matches = list(DECL.finditer(code))
    boundaries = sorted(set([m.start() for m in matches] +
                            [m.start() for m in OTHER_COMMAND.finditer(code)] + [len(code)]))
    scopes = list(SCOPE_COMMAND.finditer(code))
    scope_i = 0
    stack = []
    result = []
    for match in matches:
        while scope_i < len(scopes) and scopes[scope_i].start() < match.start():
            command = scopes[scope_i]
            kind, name = command[1], command[2] or ""
            if kind == "end":
                if stack:
                    stack.pop()
            else:
                stack.append((kind, name))
            scope_i += 1
        namespace = ".".join(name for kind, name in stack if kind == "namespace" and name)
        tail = match["tail"]
        kind = match["kind"]
        name_match = re.match(r"[ \t]+(" + NAME + r")", tail)
        raw_name = name_match[1] if name_match else ""
        if kind == "example":
            raw_name = ""
        elif kind == "instance" and raw_name in ("where", "of", "with"):
            raw_name = ""
        end_head = match.start("tail") + (name_match.end() if raw_name else 0)
        universe_match = re.match(r"\.\{[^}]*\}", code[end_head:])
        universes = universe_match[0] if universe_match else ""
        if universe_match:
            end_head += universe_match.end()
        end = boundaries[bisect.bisect_right(boundaries, match.start())]
        chunk = code[end_head:end]
        signature, binder_text, target, body = split_signature(chunk)
        line = at_line(starts, match.start())
        if raw_name.startswith("_root_."):
            qualified = raw_name[len("_root_."):]
        else:
            qualified = ".".join(x for x in (namespace, raw_name) if x)
        if not raw_name:
            qualified = f"{module}.<anonymous-{kind}@{line}>"
        mods = match["mods"].split()
        flags = []
        if kind not in ("instance", "example") and not raw_name:
            flags.append("missing_lexical_name")
        if "private" in mods:
            flags.append("private_name_requires_elaborated_resolution")
        if "where" in signature and not body:
            flags.append("where_or_equation_style_not_term_parsed")
        if re.search(r"\b(let|letI|match)\b", target):
            flags.append("dependent_target_assignment_may_be_ambiguous")
        row = {"id": f"{rel}:{line}:{kind}:{raw_name}", "file": rel, "module": module,
               "line": line, "end_line": at_line(starts, max(match.start(), end - 1)),
               "kind": kind, "raw_name": raw_name, "namespace_lexical": namespace,
               "qualified_name_candidate": qualified, "modifiers": mods,
               "inline_attributes": bool(match["attrs"]), "universes": universes,
               "signature_candidate": signature, "target_candidate": target,
               "binders_candidate": bracket_binders(binder_text),
               "body_sha256": digest(body.encode()), "source_span_sha256": digest(source[match.start():end].encode()),
               "body_characters": len(body), "parse_flags": flags,
               "kernel_status": "NOT_RUN_BY_SOURCE_SCANNER", "semantic_status": "UNASSIGNED",
               "_body": body, "_source_start": match.start()}
        result.append(row)
    return result


def closure(graph, starts):
    result = set()
    todo = list(starts)
    while todo:
        node = todo.pop()
        if node in result or node not in graph:
            continue
        result.add(node)
        todo.extend(graph[node])
    return result


def strongly_connected(graph):
    """Iterative Kosaraju, including isolated nodes and avoiding recursion limits."""
    done, order = set(), []
    for node in sorted(graph):
        if node in done:
            continue
        stack = [(node, False)]
        while stack:
            current, finish = stack.pop()
            if finish:
                order.append(current)
            elif current not in done:
                done.add(current)
                stack.append((current, True))
                stack.extend((x, False) for x in graph[current] if x not in done)
    reverse = {node: [] for node in graph}
    for node, edges in graph.items():
        for edge in edges:
            if edge in reverse:
                reverse[edge].append(node)
    done, components = set(), []
    for node in reversed(order):
        if node in done:
            continue
        component, todo = [], [node]
        while todo:
            current = todo.pop()
            if current in done:
                continue
            done.add(current)
            component.append(current)
            todo.extend(reverse[current])
        if len(component) > 1 or node in graph[node]:
            components.append(sorted(component))
    return components


def run(args):
    root, out = Path(args.root).resolve(), Path(args.out).resolve()
    if root == out:
        raise RuntimeError("--out must be a dedicated audit output directory")
    out.mkdir(parents=True, exist_ok=True)
    basis, lexer_hash = load_lexer(root)
    paths = list(root.glob("*.lean"))
    for scope in args.scopes:
        base = root / scope
        if base.is_dir():
            paths.extend(base.rglob("*.lean"))
    paths = sorted(set(paths))
    files, declarations, risks, errors = [], [], [], []
    source_texts = {}
    for path in paths:
        rel = path.relative_to(root).as_posix()
        category = "production" if rel.startswith("FinitePGroups/") else "entrypoint" if "/" not in rel else rel.split("/")[0]
        module = rel[:-5].replace("/", ".")
        try:
            data = path.read_bytes()
            source = data.decode("utf-8-sig").replace("\r\n", "\n")
            code = basis.lean_code(source)
        except Exception as exc:
            errors.append({"file": rel, "error": type(exc).__name__ + ": " + str(exc)})
            files.append({"file": rel, "category": category, "scan_status": "ERROR"})
            continue
        source_texts[rel] = code
        decls = parse_declarations(source, code, rel, module)
        declarations.extend(decls)
        imports = []
        for match in basis._IMPORT.finditer(code):
            tokens = match[1].split()
            if tokens[:1] == ["all"]:
                tokens = tokens[1:]
            if not tokens or any(not basis._MODULE.fullmatch(token) for token in tokens):
                errors.append({"file": rel, "error": "UNSUPPORTED_IMPORT_SYNTAX:" + match[1]})
            else:
                imports.extend(tokens)
        for kind, pattern in TRUST_PATTERNS.items():
            for match in re.finditer(pattern, code):
                line = code.count("\n", 0, match.start()) + 1
                risks.append({"file": rel, "category": category, "line": line, "kind": kind,
                              "token": match[0], "verdict": "INFORMATIONAL" if kind.endswith("informational") else "REVIEW_REQUIRED"})
        for decl in decls:
            target, body = normalize(decl["target_candidate"]), normalize(decl["_body"])
            if target == "Prop" and body in ("True", "False"):
                risks.append({"file": rel, "category": category, "line": decl["line"], "declaration_id": decl["id"],
                              "kind": "constant_proposition_definition", "token": body, "verdict": "SEMANTIC_REVIEW_REQUIRED"})
            if decl["kind"] in ("theorem", "lemma", "example") and target == "True":
                risks.append({"file": rel, "category": category, "line": decl["line"], "declaration_id": decl["id"],
                              "kind": "true_only_theorem", "token": "True", "verdict": "NO_SUBSTANTIVE_MATH_CLAIM_FROM_THIS_STATEMENT"})
            for binder in decl["binders_candidate"]:
                if target and normalize(binder["type"]) == target:
                    if body in set(binder["names"]) | {"byexact" + x for x in binder["names"]} | {"byassumption"}:
                        risks.append({"file": rel, "category": category, "line": decl["line"], "declaration_id": decl["id"],
                                      "kind": "conclusion_repeated_as_hypothesis", "token": binder["raw"],
                                      "verdict": "CONDITIONAL_IDENTITY_REVIEW_REQUIRED"})
            debt_tokens = sorted({m[0] for m in re.finditer(r"\b\w*(?:Debt|Residual|ExactGap|Oracle)\w*\b", decl["signature_candidate"])})
            if debt_tokens:
                risks.append({"file": rel, "category": category, "line": decl["line"], "declaration_id": decl["id"],
                              "kind": "named_obligation_in_signature", "tokens": debt_tokens, "verdict": "EXPLICIT_CONDITION_REVIEW_REQUIRED"})
        commands = Counter(re.findall(r"^[ \t]*(#\w+)\b", code, re.M))
        files.append({"file": rel, "module": module, "category": category, "sha256": digest(data),
                      "bytes": len(data), "lines": len(source.splitlines()), "scan_status": "SCANNED",
                      "imports": imports, "declaration_counts": dict(Counter(x["kind"] for x in decls)),
                      "declaration_count": len(decls), "commands": dict(commands)})
    modules = {x["module"]: x for x in files if "module" in x}
    graph = {m: sorted(set(dep for dep in row["imports"] if dep in modules)) for m, row in modules.items()}
    prod = {m for m, row in modules.items() if row["category"] == "production"}
    roots = ["FinitePGroups", "FinitePGroups.Audit.FullCertification"]
    covers = {name: closure(graph, [name]) for name in roots}
    missing = [{"module": m, "import": dep} for m, row in modules.items() for dep in row["imports"]
               if (dep == "FinitePGroups" or dep.startswith("FinitePGroups.")) and dep not in modules]
    cross_layer = [{"module": m, "import": dep} for m in prod for dep in modules[m]["imports"]
                   if dep == "work" or dep.startswith(("work.", "tmp.", "Research."))]
    graph_result = {"edge_meaning": "SOURCE_IMPORT_ONLY_NOT_ELABORATED_PROOF_DEPENDENCY", "modules": graph,
                    "external_imports": sorted({dep for row in modules.values() for dep in row["imports"] if dep not in modules}),
                    "local_import_cycles": strongly_connected(graph), "missing_production_imports": missing,
                    "production_imports_from_exploration": cross_layer,
                    "entrypoint_coverage": {name: len(items & prod) for name, items in covers.items()},
                    "outside_each_entrypoint": {name: sorted(prod - items) for name, items in covers.items()},
                    "outside_all_entrypoints": sorted(prod - set.union(*covers.values()))}

    file_categories = {row["file"]: row["category"] for row in files}
    by_short = defaultdict(list)
    by_name = defaultdict(list)
    for decl in declarations:
        if file_categories[decl["file"]] not in args.reference_categories:
            continue
        if decl["raw_name"]:
            by_short[decl["raw_name"].split(".")[-1]].append(decl)
            by_name[decl["qualified_name_candidate"]].append(decl)
    closures = {m: closure(graph, [m]) for m in graph
                if modules[m]["category"] in args.reference_categories}
    reference_rows = []
    for decl in declarations:
        if file_categories[decl["file"]] not in args.reference_categories:
            continue
        allowed = closures[decl["module"]]
        groups = defaultdict(set)
        for token in set(TOKENS.findall(decl["signature_candidate"] + " " + decl["_body"])):
            short = token.split(".")[-1]
            if short in KEYWORDS or len(short) < 3:
                continue
            for other in by_short.get(short, []):
                if other["id"] == decl["id"] or other["module"] not in allowed:
                    continue
                if other["file"] == decl["file"] and other["line"] >= decl["line"]:
                    continue
                if "private" in other["modifiers"] and other["file"] != decl["file"]:
                    continue
                groups[token].add(other["id"])
        reference_rows.append({"declaration_id": decl["id"], "edge_meaning": "APPROXIMATE_LEXICAL_REFERENCE_CANDIDATES",
                               "candidates": [{"token": token, "declaration_ids": sorted(ids), "ambiguous": len(ids) > 1}
                                              for token, ids in sorted(groups.items())]})
    duplicate_names = [{"qualified_name_candidate": name, "declarations": [x["id"] for x in rows],
                        "status": "LEGAL_PRIVATE_REUSE" if all("private" in x["modifiers"] for x in rows) else "NEEDS_ELABORATED_NAME_CHECK"}
                       for name, rows in by_name.items() if len(rows) > 1]
    orphan_rows = []
    for module in graph_result["outside_each_entrypoint"]["FinitePGroups"]:
        row = modules[module]
        if row["declaration_count"] == 0:
            kind = "IMPORT_OR_QUERY_ONLY"
        elif ".ProbeWave" in module:
            kind = "NAMED_API_RECONSTRUCTION_THEOREMS"
        elif any(x in module for x in ("ProbeL212", "ProbeHall", "SemanticRegression")):
            kind = "SEMANTIC_DIAGNOSTIC_WITH_REAL_DECLARATIONS"
        else:
            kind = "MATHEMATICAL_DECLARATIONS_REQUIRE_BUILD_OR_EXPLICIT_SCOPE_REVIEW"
        orphan_rows.append({**row, "inventory_classification": kind,
                            "in_full_certification_closure": module in covers[roots[1]],
                            "classification_authority": "SOURCE_INVENTORY_NO_EXCLUSION_GRANTED",
                            "dynamic_build_status": "NOT_RUN_BY_THIS_SCANNER"})
    summary = {"schema": SCHEMA, "timestamp_utc": datetime.now(timezone.utc).isoformat(), "root": str(root),
               "scanner_sha256": digest(Path(__file__).read_bytes()), "reused_lexer_sha256": lexer_hash,
               "scope": {"included_directories": args.scopes, "include_root_lean_files": True,
                         "excluded_dependency_packages": ".lake and every other unlisted directory",
                         "file_count_denominator": len(paths)},
               "file_counts": dict(Counter(x["category"] for x in files)),
               "scanned_files": sum(x["scan_status"] == "SCANNED" for x in files),
               "source_lines": sum(x.get("lines", 0) for x in files),
               "declaration_counts_by_category": {cat: dict(Counter(d["kind"] for d in declarations
                   if file_categories[d["file"]] == cat))
                   for cat in sorted({x["category"] for x in files})},
               "lexical_reference_categories": args.reference_categories,
               "declaration_candidates_total": len(declarations),
               "risk_counts_by_category": {cat: dict(Counter(r["kind"] for r in risks if r["category"] == cat))
                                           for cat in sorted({x["category"] for x in files})},
               "entrypoint_production_coverage": graph_result["entrypoint_coverage"],
               "production_count_denominator": len(prod), "outside_all_entrypoints": len(graph_result["outside_all_entrypoints"]),
               "orphan_classification_counts": dict(Counter(x["inventory_classification"] for x in orphan_rows)),
               "duplicate_name_candidates": len(duplicate_names), "errors": errors,
               "kernel_verification": "NOT_PERFORMED", "human_semantic_review": "NOT_PERFORMED",
               "limitations": ["Source declaration parsing is lexical, not a Lean elaborator.",
                   "Reference candidates omit instance synthesis, notation, elaborator-generated dependencies and external package internals.",
                   "Conditional interfaces and True/False definitions require contextual review, not automatic error labels.",
                   "noncomputable is informational and is not a logical-trust violation.",
                   "Acyclic imports and zero direct trust markers do not certify axiom closure or successful builds.",
                   "This scanner never awards A/B/C/D/E reliability grades or a completion certificate."]}
    dump(out / "summary.json", summary)
    dump_lines(out / "files.jsonl", files)
    dump_lines(out / "declarations.jsonl", ({k: v for k, v in x.items() if not k.startswith("_")} for x in declarations))
    dump_lines(out / "risk_candidates.jsonl", risks)
    dump(out / "module_graph.json", graph_result)
    dump_lines(out / "declaration_reference_candidates.jsonl", reference_rows)
    dump(out / "duplicate_name_candidates.json", duplicate_names)
    dump(out / "outside_root_inventory.json", orphan_rows)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not errors else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--scopes", nargs="+", default=["FinitePGroups", "work", "tmp"])
    parser.add_argument("--reference-categories", nargs="+", default=["production", "entrypoint"])
    return run(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
