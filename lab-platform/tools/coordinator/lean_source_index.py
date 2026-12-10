"""Lean source syntax, declaration models and repository index.

This owner parses source text and maintains the existing repository index cache.
It makes no declaration acceptance or native-execution decision.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]


LEAN_RESERVED_WORDS = {
    "have", "obtain", "intro", "intros", "exact", "apply", "refine",
    "cases", "rcases", "rfl", "simp", "group", "ring", "ext", "calc",
    "rw", "rwa", "by", "fun", "let", "if", "then", "else", "match", "with",
    "type", "prop", "sort", "nat", "int", "true", "false", "and", "or", "not"
}


@dataclass
class LeanBinder:
    raw: str
    names: List[str]
    type_str: str
    bracket: str  # '()', '{}', '[]', '⦃⦄'
    is_typeclass: bool = False
    is_hypothesis: bool = False


@dataclass
class LeanDeclaration:
    name: str
    short_name: str
    kind: str  # 'theorem', 'def', 'lemma', 'structure', etc.
    file_path: str
    module: str
    line_number: int
    universes: str
    binders: List[LeanBinder]
    target_type: str
    body: str
    raw_signature: str
    has_sorry: bool = False


def _split_balanced_binders(param_str: str) -> List[Tuple[str, str]]:
    """Parse binder segments like (h : P) {x : T} [Group G] taking into account nested brackets."""
    binders = []
    i = 0
    n = len(param_str)
    pairs = {'(': ')', '{': '}', '[': ']', '⦃': '⦄'}

    while i < n:
        while i < n and param_str[i].isspace():
            i += 1
        if i >= n:
            break
        ch = param_str[i]
        if ch in pairs:
            closing = pairs[ch]
            start = i
            depth = 1
            i += 1
            while i < n and depth > 0:
                if param_str[i] == ch:
                    depth += 1
                elif param_str[i] == closing:
                    depth -= 1
                i += 1
            segment = param_str[start:i]
            bracket_type = ch + closing
            binders.append((segment, bracket_type))
        else:
            # Bare unparenthesized token
            start = i
            while i < n and not param_str[i].isspace() and param_str[i] not in pairs and param_str[i] != ':':
                i += 1
            token = param_str[start:i]
            if token:
                binders.append((token, 'bare'))
    return binders


def _find_top_level_assignment(decl_chunk: str) -> Optional[int]:
    """Return the offset of the declaration-level ``:=``.

    Named arguments such as ``(G := H)`` are legal inside theorem binders and
    must not be mistaken for the assignment that starts the declaration body.
    The declaration assignment is the first ``:=`` encountered outside every
    balanced binder delimiter.
    """
    d_paren = 0
    d_brace = 0
    d_bracket = 0
    d_french = 0
    i = 0
    n = len(decl_chunk)
    while i < n:
        ch = decl_chunk[i]
        if ch == ':':
            if d_paren == 0 and d_brace == 0 and d_bracket == 0 and d_french == 0:
                if i + 1 < n and decl_chunk[i + 1] == '=':
                    return i
        elif ch == '(':
            d_paren += 1
        elif ch == ')':
            if d_paren > 0:
                d_paren -= 1
        elif ch == '{':
            d_brace += 1
        elif ch == '}':
            if d_brace > 0:
                d_brace -= 1
        elif ch == '[':
            d_bracket += 1
        elif ch == ']':
            if d_bracket > 0:
                d_bracket -= 1
        elif ch == '⦃':
            d_french += 1
        elif ch == '⦄':
            if d_french > 0:
                d_french -= 1
        i += 1
    return None


def parse_lean_binder(segment: str, bracket: str) -> LeanBinder:
    inner = segment
    if bracket in ('()', '{}', '[]', '⦃⦄') and len(segment) >= 2:
        inner = segment[1:-1].strip()

    # Check if there is a colon separating names and type
    colon_idx = -1
    depth = 0
    for idx, c in enumerate(inner):
        if c in '({[⦃':
            depth += 1
        elif c in ')}]⦄':
            depth -= 1
        elif c == ':' and depth == 0:
            colon_idx = idx
            break

    if colon_idx != -1:
        left = inner[:colon_idx].strip()
        right = inner[colon_idx + 1:].strip()
        names = [name.strip() for name in left.split() if name.strip()]
        type_str = right
    else:
        # e.g. [Group G] or [Fact p.Prime]
        names = []
        type_str = inner.strip()

    is_typeclass = (bracket == '[]')
    # A hypothesis is an explicit or implicit binder with a Prop or colon
    is_hypothesis = (not is_typeclass) and bool(names) and (
        any(name.startswith('h') for name in names) or
        any(kw in type_str for kw in ('Prop', 'Debt', 'Gap', '∀', '∃', '=', '≤', '<', '¬', '∧', '∨', '↔', '≃*'))
    )

    return LeanBinder(
        raw=segment,
        names=names,
        type_str=type_str,
        bracket=bracket,
        is_typeclass=is_typeclass,
        is_hypothesis=is_hypothesis,
    )


_REPO_INDEX_CACHE: Dict[Path, "LeanEnvironmentIndex"] = {}


_RE_NAMESPACE = re.compile(r"^namespace\s+([A-Za-z0-9_.']+)\s*$")


_RE_SECTION = re.compile(r"^section(?:\s+([A-Za-z0-9_.']+))?\s*$")


_RE_END = re.compile(r"^end(?:\s+([A-Za-z0-9_.']+))?\s*$")


_RE_VARIABLE = re.compile(r"^variable\b(.*)$")


def _strip_lean_comments(text: str) -> List[str]:
    lines = text.splitlines()
    clean_lines = []
    in_block_comment = False
    for line in lines:
        if in_block_comment:
            if "-/" in line:
                in_block_comment = False
                line = line.split("-/", 1)[1]
            else:
                clean_lines.append("")
                continue
        while "/-" in line:
            before, after = line.split("/-", 1)
            if "-/" in after:
                line = before + " " + after.split("-/", 1)[1]
            else:
                line = before
                in_block_comment = True
                break
        if "--" in line:
            line = line.split("--", 1)[0]
        clean_lines.append(line)
    return clean_lines


def _lean_scope_context(clean_lines: List[str]) -> Tuple[Dict[int, str], Dict[int, List[LeanBinder]]]:
    scope_stack: list[dict[str, Any]] = [{"kind": "root", "name": "", "variables": []}]
    ns_at_line: dict[int, str] = {}
    vars_at_line: dict[int, list[LeanBinder]] = {}

    in_var_block = False
    for i, line in enumerate(clean_lines, 1):
        s = line.strip()
        mns = _RE_NAMESPACE.match(s)
        if mns:
            in_var_block = False
            scope_stack.append({"kind": "namespace", "name": mns.group(1), "variables": []})
        else:
            msec = _RE_SECTION.match(s)
            if msec:
                in_var_block = False
                scope_stack.append({"kind": "section", "name": msec.group(1) or "", "variables": []})
            else:
                mend = _RE_END.match(s)
                if mend:
                    in_var_block = False
                    if len(scope_stack) > 1:
                        scope_stack.pop()
                else:
                    mvar = _RE_VARIABLE.match(s)
                    if mvar:
                        in_var_block = True
                        var_str = mvar.group(1).strip()
                        if var_str:
                            for seg, brk in _split_balanced_binders(var_str):
                                scope_stack[-1]["variables"].append(parse_lean_binder(seg, brk))
                    elif in_var_block:
                        if s.startswith(("theorem", "lemma", "def", "structure", "inductive", "class", "abbrev", "axiom", "opaque", "open", "import", "#")):
                            in_var_block = False
                        elif s and s[0] in "({[⦃":
                            for seg, brk in _split_balanced_binders(s):
                                scope_stack[-1]["variables"].append(parse_lean_binder(seg, brk))
                        elif not s:
                            pass
                        else:
                            in_var_block = False

        current_ns = ".".join(frame["name"] for frame in scope_stack if frame["kind"] == "namespace" and frame["name"])
        ns_at_line[i] = current_ns
        active_vars: list[LeanBinder] = []
        for frame in scope_stack:
            active_vars.extend(frame["variables"])
        vars_at_line[i] = list(active_vars)
    return ns_at_line, vars_at_line


class LeanEnvironmentIndex:
    """Indexes and parses Lean declarations from the local repository."""

    def __init__(self, root: Path = ROOT):
        self.root = Path(root).resolve()
        self.decls: Dict[str, LeanDeclaration] = {}
        self.short_to_decls: Dict[str, List[LeanDeclaration]] = {}
        self.file_to_mod: Dict[str, str] = {}
        self.mod_to_file: Dict[str, str] = {}
        self.file_imports: Dict[str, List[str]] = {}
        self.import_closure: Dict[str, Set[str]] = {}
        self._indexed = False

    def index_repo(self) -> None:
        if self._indexed:
            return
        cached = _REPO_INDEX_CACHE.get(self.root)
        if cached is not None and cached._indexed:
            self.decls = cached.decls
            self.short_to_decls = cached.short_to_decls
            self.file_to_mod = cached.file_to_mod
            self.mod_to_file = cached.mod_to_file
            self.file_imports = cached.file_imports
            self.import_closure = cached.import_closure
            self._indexed = True
            return
        search_dirs = [self.root / "FinitePGroups"]
        lean_files = []
        for sdir in search_dirs:
            if sdir.is_dir():
                lean_files.extend(sdir.rglob("*.lean"))

        # Fast on-disk cache check via file mtime + size metadata
        cache_path = self.root / ".coord" / "lean_env_index_v1.pkl"
        current_meta: Dict[str, Tuple[int, int]] = {}
        for p in lean_files:
            try:
                st = p.stat()
                rel = str(p.relative_to(self.root)).replace("\\", "/")
                current_meta[rel] = (st.st_mtime_ns, st.st_size)
            except Exception:
                pass

        if cache_path.is_file():
            try:
                import pickle
                with open(cache_path, "rb") as cf:
                    cached_data = pickle.load(cf)
                if isinstance(cached_data, dict) and cached_data.get("file_meta") == current_meta:
                    self.decls = cached_data["decls"]
                    self.short_to_decls = cached_data["short_to_decls"]
                    self.file_to_mod = cached_data["file_to_mod"]
                    self.mod_to_file = cached_data["mod_to_file"]
                    self.file_imports = cached_data["file_imports"]
                    self.import_closure = cached_data["import_closure"]
                    self._indexed = True
                    _REPO_INDEX_CACHE[self.root] = self
                    return
            except Exception:
                pass

        # Phase 1: record module names and imports
        for p in lean_files:
            rel = str(p.relative_to(self.root)).replace("\\", "/")
            mod = rel.replace(".lean", "").replace("/", ".")
            self.file_to_mod[rel] = mod
            self.mod_to_file[mod] = rel

            text = p.read_text(encoding="utf-8")
            imports = []
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("import "):
                    m = line.split("import ", 1)[1].strip()
                    for sub_m in m.split():
                        sub_m = sub_m.strip()
                        if sub_m.startswith("--"):
                            break
                        if sub_m.startswith("FinitePGroups"):
                            imports.append(sub_m)
            self.file_imports[rel] = imports

        # Phase 2: compute transitive import closure for each file
        for rel in self.file_to_mod:
            closure = {self.file_to_mod[rel]}
            queue = list(self.file_imports.get(rel, []))
            while queue:
                curr = queue.pop(0)
                if curr not in closure:
                    closure.add(curr)
                    target_file = self.mod_to_file.get(curr)
                    if target_file:
                        for imp in self.file_imports.get(target_file, []):
                            if imp not in closure:
                                queue.append(imp)
            self.import_closure[rel] = closure

        # Phase 3: index declarations
        for p in lean_files:
            try:
                self._index_file(p)
            except Exception:
                pass
        self._indexed = True
        _REPO_INDEX_CACHE[self.root] = self

        # Save to disk cache
        try:
            import pickle
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_cache = cache_path.with_suffix(".tmp")
            cache_payload = {
                "file_meta": current_meta,
                "decls": self.decls,
                "short_to_decls": self.short_to_decls,
                "file_to_mod": self.file_to_mod,
                "mod_to_file": self.mod_to_file,
                "file_imports": self.file_imports,
                "import_closure": self.import_closure,
            }
            with open(tmp_cache, "wb") as cf:
                pickle.dump(cache_payload, cf, protocol=pickle.HIGHEST_PROTOCOL)
            tmp_cache.replace(cache_path)
        except Exception:
            pass

    def _index_file(self, file_path: Path) -> None:
        text = file_path.read_text(encoding="utf-8")
        rel_path = str(file_path.relative_to(self.root)).replace("\\", "/")
        mod = self.file_to_mod.get(rel_path, rel_path.replace(".lean", "").replace("/", "."))

        # Strip comments
        clean_lines = _strip_lean_comments(text)

        clean_text = "\n".join(clean_lines)

        # Track Lean scopes (`namespace`, `section`, `end`) and `variable` binders.
        ns_at_line, vars_at_line = _lean_scope_context(clean_lines)

        decl_pattern = re.compile(
            r"^[ \t]*(?:(?:noncomputable|protected|private|scoped|unsafe)\s+)*(theorem|lemma|def|structure|inductive|class|abbrev|axiom|opaque)\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)(?:\.\{([A-Za-z0-9_, ]+)\})?",
            re.MULTILINE,
        )

        matches = list(decl_pattern.finditer(clean_text))
        for m_idx, match in enumerate(matches):
            kind = match.group(1)
            raw_name = match.group(2)
            universes = match.group(3) or ""
            start_pos = match.start()
            line_no = clean_text[:start_pos].count("\n") + 1

            next_start = matches[m_idx + 1].start() if m_idx + 1 < len(matches) else len(clean_text)
            decl_chunk = clean_text[match.end():next_start]

            assignment_offset = _find_top_level_assignment(decl_chunk)
            depth_paren = depth_brace = depth_bracket = depth_french = 0
            found_colon_idx = -1

            limit = assignment_offset if assignment_offset is not None else len(decl_chunk)
            for idx, ch in enumerate(decl_chunk[:limit]):
                if ch == '(': depth_paren += 1
                elif ch == ')': depth_paren -= 1
                elif ch == '{': depth_brace += 1
                elif ch == '}': depth_brace -= 1
                elif ch == '[': depth_bracket += 1
                elif ch == ']': depth_bracket -= 1
                elif ch == '⦃': depth_french += 1
                elif ch == '⦄': depth_french -= 1
                elif ch == ':' and depth_paren == 0 and depth_brace == 0 and depth_bracket == 0 and depth_french == 0:
                    found_colon_idx = idx
                    break

            if found_colon_idx != -1:
                binders_str = decl_chunk[:found_colon_idx].strip()
                if assignment_offset is not None:
                    target_str = decl_chunk[found_colon_idx + 1:assignment_offset].strip()
                    body_str = decl_chunk[assignment_offset + 2:].strip()
                else:
                    target_str = decl_chunk[found_colon_idx + 1:].strip()
                    body_str = ""
            else:
                binders_str = ""
                target_str = ""
                body_str = decl_chunk[assignment_offset + 2:].strip() if assignment_offset is not None else ""

            has_sorry = bool(re.search(r"\b(sorry|admit)\b", body_str))

            parsed_binders = []
            if binders_str:
                for seg, brk in _split_balanced_binders(binders_str):
                    parsed_binders.append(parse_lean_binder(seg, brk))

            # Associate active variables from surrounding scope if referenced by declaration
            active_vars = vars_at_line.get(line_no, [])
            selected_vars: list[LeanBinder] = []
            if active_vars:
                all_decl_text = decl_chunk[:limit] + " " + body_str
                used_names: set[str] = set()
                for vb in active_vars:
                    for name in vb.names:
                        if re.search(rf"\b{re.escape(name)}\b", all_decl_text):
                            used_names.add(name)
                changed = True
                while changed:
                    changed = False
                    for vb in active_vars:
                        if any(name in used_names for name in vb.names):
                            for other_vb in active_vars:
                                for other_name in other_vb.names:
                                    if other_name not in used_names and re.search(rf"\b{re.escape(other_name)}\b", vb.type_str):
                                        used_names.add(other_name)
                                        changed = True
                for vb in active_vars:
                    is_used = False
                    if vb.names and any(name in used_names for name in vb.names):
                        is_used = True
                    elif not vb.names and any(re.search(rf"\b{re.escape(un)}\b", vb.type_str) for un in used_names):
                        is_used = True
                    if is_used:
                        selected_vars.append(vb)

            existing_names = {name for b in parsed_binders for name in b.names if name}
            selected_vars = [vb for vb in selected_vars if not (vb.names and any(name in existing_names for name in vb.names))]
            parsed_binders = selected_vars + parsed_binders

            short_name = raw_name.split(".")[-1]
            # Prefer the enclosing Lean namespace (matches `#check` FQDNs).
            ns = ns_at_line.get(line_no, "")
            if raw_name.startswith("FinitePGroups"):
                fqdn = raw_name
            elif ns and raw_name.startswith(ns + "."):
                fqdn = raw_name
            elif ns:
                fqdn = f"{ns}.{raw_name}"
            else:
                fqdn = f"{mod}.{raw_name}"

            decl_obj = LeanDeclaration(
                name=fqdn,
                short_name=short_name,
                kind=kind,
                file_path=rel_path,
                module=mod,
                line_number=line_no,
                universes=universes,
                binders=parsed_binders,
                target_type=target_str,
                body=body_str,
                raw_signature=decl_chunk[:limit].strip(),
                has_sorry=has_sorry,
            )

            self.decls[fqdn] = decl_obj
            if len(short_name) >= 3 and short_name.lower() not in LEAN_RESERVED_WORDS:
                self.short_to_decls.setdefault(short_name, []).append(decl_obj)
            self.short_to_decls.setdefault(raw_name, []).append(decl_obj)

    def find_declaration(self, fqdn_or_name: str) -> Optional[LeanDeclaration]:
        """Resolve a declaration by exact FQDN or a unique path-suffix match.

        Short-name ambiguity is fail-closed: if more than one declaration could
        match, return None instead of silently picking the first hit (T01).
        """
        self.index_repo()
        if not fqdn_or_name:
            return None
        if isinstance(fqdn_or_name, (list, tuple)):
            if not fqdn_or_name:
                return None
            fqdn_or_name = fqdn_or_name[0]
        if fqdn_or_name in self.decls:
            return self.decls[fqdn_or_name]

        q_parts = fqdn_or_name.split(".")

        def _is_suffix_match(name: str) -> bool:
            return name == fqdn_or_name or name.endswith("." + fqdn_or_name)

        suffix_hits = [d for name, d in self.decls.items() if _is_suffix_match(name)]
        if len(suffix_hits) == 1:
            return suffix_hits[0]
        if len(suffix_hits) > 1:
            return None

        last = q_parts[-1]
        last_hits = [
            d for name, d in self.decls.items()
            if name == last or name.endswith("." + last)
        ]
        if len(q_parts) == 1:
            return last_hits[0] if len(last_hits) == 1 else None

        # Multi-segment query: require every segment to appear in the FQDN path.
        filtered = [
            d for d in last_hits
            if all(part in d.name.split(".") for part in q_parts)
        ]
        return filtered[0] if len(filtered) == 1 else None


def _extract_lean_app_args(expr: str, head_name: str) -> List[str]:
    """Extract arguments applied to head_name in expr, respecting brackets."""
    if not head_name or not expr:
        return []
    pattern = rf"\b(?:[A-Za-z0-9_.]+\.)?{re.escape(head_name)}\b"
    m = re.search(pattern, expr)
    if not m:
        return []
    rest = expr[m.end():].lstrip()
    if rest.startswith(".{"):
        end_u = rest.find("}")
        if end_u != -1:
            rest = rest[end_u + 1:].lstrip()

    args: List[str] = []
    i = 0
    n = len(rest)
    while i < n:
        while i < n and rest[i].isspace():
            i += 1
        if i >= n:
            break
        if rest[i:i+2] in (":=", "->"):
            break
        if rest[i:i+1] in ("\n", "→", "↔", ";"):
            break
        ch = rest[i]
        if ch in "({[":
            bracket_map = {"(": ")", "{": "}", "[": "]"}
            close_b = bracket_map[ch]
            start = i
            depth = 0
            while i < n:
                if rest[i] == ch:
                    depth += 1
                elif rest[i] == close_b:
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            args.append(rest[start:i])
        else:
            if rest[i] in ")}],":
                break
            start = i
            while i < n and not rest[i].isspace() and rest[i] not in "()[]{};,\n":
                if rest[i:i+2] in (":=", "->") or rest[i:i+1] in ("→", "↔"):
                    break
                i += 1
            if i == start:
                break
            token = rest[start:i]
            if token in (":=", "->", "→", "↔", ":"):
                break
            if token:
                args.append(token)
    return args


GLOBAL_LEAN_INDEX = LeanEnvironmentIndex()
