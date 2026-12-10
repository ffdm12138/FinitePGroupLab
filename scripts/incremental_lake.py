#!/usr/bin/env python3
"""Plan a local Lean import cone and build a single named module with Lake.

The header scanner is extracted from FinitePGroupLab's build input manifest.
Lake remains the authority for dependency validity and artifact reuse.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import subprocess
import sys

MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*")


class PlanError(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise PlanError(reason)


def _header_tokens(text):
    """Lazily scan header words/comments; never interpret body strings or chars."""
    cursor = 0
    while cursor < len(text):
        if text[cursor].isspace():
            cursor += 1
        elif text.startswith("--", cursor):
            while cursor < len(text) and text[cursor] not in "\r\n":
                cursor += 1
        elif text.startswith("/-", cursor):
            depth, cursor = 1, cursor + 2
            while cursor < len(text) and depth:
                if text.startswith("/-", cursor):
                    depth, cursor = depth + 1, cursor + 2
                elif text.startswith("-/", cursor):
                    depth, cursor = depth - 1, cursor + 2
                else:
                    cursor += 1
            need(depth == 0, "UNTERMINATED_HEADER_COMMENT")
        else:
            start = cursor
            while (cursor < len(text) and not text[cursor].isspace()
                   and not text.startswith(("/-", "--", "-/"), cursor)):
                cursor += 1
            need(cursor > start, "UNEXPECTED_HEADER_COMMENT_TERMINATOR")
            yield text[start:cursor]


def _header(text):
    """Parse only the import header, stopping before the first body command.

    The legacy inventory lexer is intentionally not used: valid Lean character
    and raw-string literals in a body must not affect its already parsed header.
    Unsupported import names and malformed header prefixes still fail closed.
    """
    tokens = iter(_header_tokens(text))
    token = next(tokens, None)
    is_module = token == "module"
    if is_module:
        token = next(tokens, None)
    prelude = token == "prelude"
    if prelude:
        token = next(tokens, None)
    imports = []
    while token in {"public", "meta", "import"}:
        public = token == "public"
        if public:
            token = next(tokens, None)
        meta = token == "meta"
        if meta:
            token = next(tokens, None)
        need(token is not None, "INCOMPLETE_IMPORT_PREFIX")
        if token != "import":
            need(token not in {"public", "meta", "module", "prelude", "all"}, "MALFORMED_IMPORT_PREFIX")
            break  # e.g. public section / meta def: do not scan their bodies.
        token = next(tokens, None)
        all_data = token == "all"
        if all_data:
            token = next(tokens, None)
        need(is_module or not (public or meta or all_data), "IMPORT_MODIFIER_WITHOUT_MODULE")
        need(not (public and all_data), "PUBLIC_IMPORT_ALL")
        need(token is not None and MODULE.fullmatch(token), "MODULE_NAME")
        imports.append(token)
        token = next(tokens, None)
    need(token not in {"module", "prelude", "all"}, "MISPLACED_HEADER_TOKEN")
    if not prelude:
        imports.append("Init")
    return is_module, imports

def checked_roots(project, source_dirs):
    roots = []
    for name in source_dirs or ["."]:
        root = (project / name).resolve(strict=True)
        need(root.is_relative_to(project) and root.is_dir(), f"Not a project source directory: {name}")
        if root not in roots:
            roots.append(root)
    return roots


def local_graph(roots, namespaces):
    graph = {}
    for namespace in sorted(set(namespaces)):
        need(MODULE.fullmatch(namespace), f"Unsupported local namespace: {namespace}")
        stem = Path(*namespace.split("."))
        for root in roots:
            base = root / stem
            sources = sorted(base.rglob("*.lean"))
            if base.with_suffix(".lean").is_file():
                sources.insert(0, base.with_suffix(".lean"))
            for path in sources:
                need(path.resolve().is_relative_to(root), f"Source resolves outside its root: {path.name}")
                name = ".".join(path.relative_to(root).with_suffix("").parts)
                need(MODULE.fullmatch(name), f"Unsupported local module: {name}")
                need(name not in graph, f"Multiple sources for {name}")
                graph[name] = sorted(set(_header(path.read_text(encoding="utf-8-sig"))[1]))
    return graph


def plan(graph, target, changed):
    need(target in graph, f"Local source not found for {target}")
    topo, visiting, visited = [], set(), set()

    def visit(name):
        if name not in graph or name in visited:
            return
        need(name not in visiting, f"Local import cycle at {name}")
        visiting.add(name)
        for parent in graph[name]:
            visit(parent)
        visiting.remove(name)
        visited.add(name)
        topo.append(name)

    visit(target)
    consumers = defaultdict(set)
    external = set()
    for module, parents in graph.items():
        for parent in parents:
            consumers[parent].add(module)
            if module in visited and parent not in graph:
                external.add(parent)
    impacted = set(changed)
    queue = list(impacted)
    while queue:
        for child in consumers[queue.pop()]:
            if child not in impacted:
                impacted.add(child)
                queue.append(child)
    return {
        "target": target,
        "local_dependencies_first": topo,
        "imports_outside_local_inventory": sorted(external),
        "affected_in_target_cone": [name for name in topo if name in impacted],
    }


def build(project, target):
    # The lock covers this wrapper only; it does not lock out other Lake clients.
    lock = project / ".lake" / "incremental-lake.lock"
    lock.parent.mkdir(exist_ok=True)
    try:
        lock.mkdir()
    except FileExistsError as exc:
        raise PlanError(f"Wrapper lock exists: {lock}") from exc
    try:
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        return subprocess.run(
            ["lake", "build", "+" + target], cwd=project, creationflags=flags, check=False,
        ).returncode
    finally:
        lock.rmdir()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "build"))
    parser.add_argument("target", help="Explicit dotted Lean module, not a package target")
    parser.add_argument("--root", default=".", type=Path)
    parser.add_argument("--source-dir", action="append", default=[])
    parser.add_argument("--namespace", action="append", default=[])
    parser.add_argument("--changed", action="append", default=[], help="Changed module, plan only")
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve(strict=True)
        need(root.is_dir() and any((root / f).is_file() for f in ("lakefile.toml", "lakefile.lean")),
             "Root must be a Lake project")
        need(MODULE.fullmatch(args.target) and "." in args.target,
             "Use an explicit dotted leaf or consumer, e.g. MyProject.Proof.Step")
        need(all(MODULE.fullmatch(n) for n in args.changed), "Unsupported changed module name")
        roots = checked_roots(root, args.source_dir)
        if args.action == "build":
            need(not args.changed, "--changed is for planning, not a build filter")
            rel = Path(*args.target.split(".")).with_suffix(".lean")
            matches = [p for p in (src / rel for src in roots) if p.is_file()]
            need(len(matches) == 1 and matches[0].resolve().is_relative_to(root),
                 "Target must resolve to exactly one local source file")
            return build(root, args.target)
        namespaces = args.namespace or [args.target.split(".")[0]]
        print(json.dumps(plan(local_graph(roots, namespaces), args.target, args.changed), indent=2))
        return 0
    except (ValueError, OSError, RecursionError) as exc:
        print(f"incremental-lake: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
