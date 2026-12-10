"""Admission for new builds only. Historical receipt readers keep their original rules."""
from __future__ import annotations
from build_intent_policy import (
    ERROR,
    ROOTS,
    FULL_INTENTS,
    FULL_REPLAY,
    EXTERNAL_REPLAY,
    ROOT_KEYS,
    refused,
    static_intent_reason,
    _NATIVE_MODULE_RE,
    _NATIVE_LEGACY_FRESH,
    native_candidate,
)

import hashlib

from basis_inventory import native_local_imports as local_imports, native_module_path
import basis_portfolio as portfolio
import theorem_tree_lineage as lineage
module_path = native_module_path
from native_subject_registry import (
    FIXED_LIBRARY_REGISTRATION,
    NATIVE_DERIVED,
    NATIVE_FOUR_REGISTRATION_KIND,
    NATIVE_LOCKED_LIBRARY_KIND,
    NATIVE_MULTIPLE_REGISTRATION_KIND,
    NATIVE_PARENT_SET_KINDS,
    NATIVE_PILOT,
    NATIVE_REGISTRATION_KIND,
    NATIVE_SCIENCE_REGISTRATION_KIND,
    NATIVE_TAG,
    _NATIVE_BUILD_RE,
    _SCIENCE_REGISTRATION_READER,
    _native_registrations,
    native_command,
    native_registrations,
    native_source,
    science_registration_api,
)
import re
from pathlib import Path, PurePosixPath

if __package__:
    from .basis_inventory import lean_code
else:
    from basis_inventory import lean_code

# Both fixed generation recipes construct a root build followed by a whole target vector.
RETIRED_SELF_SHA = "54391e6922365cbeef053eb1e3cf53b3b2303da47b48e98d3edf8e6458cd5aa7"
MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9']*(?:\.[A-Za-z_][A-Za-z_0-9']*)*\Z")
HEADER = re.compile(r"^(?:(?:public|private|meta)\s+)*import\b")








import basis_replay as _static_basis_replay

def inspect_sources(root, sources, *, stdin_imports=()):
    # Public inspections are fresh. No caller may inject a parsed/paid cache.
    return _inspect_sources(root, sources, stdin_imports=stdin_imports,
                            read_imports=lambda source, _sha: local_imports(source))


def _inspect_sources(root, sources, *, stdin_imports=(), read_imports):
    root = Path(root).resolve()
    todo = list(sources)
    visited = set()
    imported = {name.casefold() for name in stdin_imports}
    while todo:
        input_path = root / todo.pop()
        path = input_path.resolve(strict=True)
        if stdin_imports and path != input_path:
            raise ValueError("STDIN_LOCAL_SOURCE_ALIAS")
        relative = path.relative_to(root)
        name = ".".join(relative.with_suffix("").parts)
        if name.casefold() in ROOT_KEYS:
            raise ValueError("AGGREGATE:" + name)
        if path in visited:
            continue
        if stdin_imports and len(visited) >= 64:
            raise ValueError("STDIN_LOCAL_IMPORT_LIMIT")
        visited.add(path)
        source = path.read_text(encoding="utf-8-sig")
        source_sha = hashlib.sha256(source.encode("utf-8")).hexdigest()
        if source_sha == RETIRED_SELF_SHA:
            raise ValueError("UNSPLIT_SELF_B2")
        for dep in read_imports(source, source_sha):
            if dep.casefold() in ROOT_KEYS:
                raise ValueError("AGGREGATE_IMPORT:" + dep)
            rel = native_module_path(dep)
            if (root / rel).is_file() or dep.startswith("FinitePGroups."):
                imported.add(dep.casefold())
                todo.append(rel)
    # An alias can copy the aggregate's imports instead of importing its name.
    for aggregate in ROOTS[:2]:
        path = root / native_module_path(aggregate)
        if path.is_file():
            source = path.read_text(encoding="utf-8-sig")
            source_sha = hashlib.sha256(source.encode("utf-8")).hexdigest()
            direct = {m.casefold() for m in read_imports(source, source_sha)
                      if (root / native_module_path(m)).is_file()}
            if direct and direct <= imported:
                raise ValueError("EQUIVALENT_AGGREGATE:" + aggregate)


    return visited


# Only the audit's two finite query grammars and its source-bound contract
# witness are meaningful at the legacy stdin entry points.
_STDIN_NAME = re.compile(r"[^\W\d][\w']*(?:\.[^\W\d][\w']*)*\Z")
_QUERY_PREFIX = "set_option pp.deepTerms true in\nset_option pp.universes true in\n#check @"
_TRUNCATED_WITNESS_TERM = "(by -- by omega\n first | decide | omega | refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> decide)"


def _witness_goal(goal):
    # The sole multiline fragment the existing witness builder may generate
    # is its fixed replacement for a truncated pretty-printed proof argument.
    text = goal.replace(_TRUNCATED_WITNESS_TERM, "_")
    # Reject notation introducers and everything except identifier/math tokens.
    # Full elaboration of unfamiliar syntax belongs in a scoped broker file.
    import unicodedata
    safe_ascii = " ()[]{},.:_@'+-*/^=<>&|!~"
    if (not text or len(text) > 65536
            or any(not (c.isalnum() or c in safe_ascii or (not c.isascii()
                and unicodedata.category(c) in {"Sm","Ps","Pe","Mn","Mc","No","Pc"})) for c in text)
            or any(x in text for x in
            ("\n","\r",";","#","--","/-","-/",'"',"`","«","»","\\",":="))
            or re.search(r"\b(?:by|do|run_tac|run_cmd|elab|macro|syntax|command_elab|import|"
                         r"unsafe|initialize|set_option|theorem|example|axiom|sorry|admit)\b", text)):
        raise ValueError("STDIN_WITNESS_TERM_REQUIRES_BROKER")


def stdin_scope_reason(root, source, purpose, *, witness=None):
    """Check the exact carrier and its local import closure before lock or spawn."""
    try:
        if type(source) is not str or len(source.encode("utf-8")) > 131072 or "\r" in source:
            raise ValueError("UNBOUNDED_STDIN")
        lines = source.removesuffix("\n").split("\n")
        imports = []
        while lines and lines[0].startswith("import "):
            name = lines.pop(0)[7:]
            if not MODULE.fullmatch(name) or name in imports:
                raise ValueError("STDIN_IMPORT_NAME")
            imports.append(name)
        if not imports or len(imports) > 64 or not lines or not source.endswith("\n"):
            raise ValueError("STDIN_NAMED_IMPORTS_REQUIRED")
        if purpose == "axioms":
            names = []
            for line in lines:
                if not line.startswith("#print axioms "):
                    raise ValueError("STDIN_AXIOM_QUERY_REQUIRED")
                names.append(line[len("#print axioms "):])
        elif purpose == "check" and witness is None:
            body = "\n".join(lines) + "\n"
            names = []
            while body.startswith(_QUERY_PREFIX):
                name, sep, body = body[len(_QUERY_PREFIX):].partition("\n")
                if not sep:
                    raise ValueError("STDIN_TYPE_QUERY_REQUIRED")
                names.append(name)
            if body:
                raise ValueError("STDIN_TYPE_QUERY_REQUIRED")
        elif purpose == "check" and witness is not None:
            # The caller can supply this structured provenance only after the
            # successful query for both elaborated types. No raw witness fallback.
            source_name, proof_name = witness
            names = [source_name, proof_name]
            if (lines[0] != "" or len(lines) < 4
                    or lines[-2:] != ["  " + proof_name, "#check contract_witness"]):
                raise ValueError("STDIN_GENERATED_WITNESS_REQUIRED")
            statement = "\n".join(lines[1:-2])
            prefix = "theorem contract_witness : "
            if not statement.startswith(prefix) or not statement.endswith(" :="):
                raise ValueError("STDIN_GENERATED_WITNESS_REQUIRED")
            _witness_goal(statement[len(prefix):-3])
        else:
            raise ValueError("STDIN_PURPOSE")
        if not 1 <= len(names) <= 64 or not all(_STDIN_NAME.fullmatch(n) for n in names):
            raise ValueError("STDIN_NAMED_QUERY_REQUIRED")
        root = Path(root).resolve()
        paths = inspect_sources(root, [native_module_path(m) for m in imports], stdin_imports=imports)
        for path in paths:
            relative = path.relative_to(root).with_suffix(".olean")
            olean = root / ".lake/build/lib/lean" / relative
            if olean.resolve() != olean or not olean.is_file() or olean.stat().st_size == 0:
                raise ValueError("STDIN_PREBUILT_LOCAL_MODULE_REQUIRED:" + str(relative))
    except (OSError, RuntimeError, ValueError, TypeError, UnicodeError) as exc:
        return refused(str(exc))
    return ""


def stdin_command(root):
    """Use the actual pinned native binaries, project TOML, and existing package environment."""
    import os
    root = Path(root).resolve()
    config = root / "lakefile.toml"
    if config.resolve() != config or not config.is_file():
        raise ValueError(refused("STDIN_PROJECT_TOML_REQUIRED"))
    pin_file = root / "lean-toolchain"
    if pin_file.resolve() != pin_file or pin_file.stat().st_size > 4096:
        raise ValueError(refused("STDIN_TOOLCHAIN_PIN"))
    pin = pin_file.read_text(encoding="utf-8-sig").strip()
    if not re.fullmatch(r"leanprover/lean4:v[0-9A-Za-z_.-]+", pin):
        raise ValueError(refused("STDIN_TOOLCHAIN_PIN"))
    if (any(os.environ.get(k) for k in ("LEAN_SYSROOT", "LEAN_PATH", "LEAN_SRC_PATH"))
            or os.environ.get("ELAN_TOOLCHAIN") not in (None, "", pin)):
        raise ValueError(refused("STDIN_TOOLCHAIN_OR_SEARCH_PATH_OVERRIDE"))
    home = Path(os.environ.get("ELAN_HOME") or (Path.home() / ".elan"))
    binary_dir = (home / "toolchains" / pin.replace("/", "--").replace(":", "---") / "bin").resolve()
    binaries = [binary_dir / (name + (".exe" if os.name == "nt" else "")) for name in ("lake","lean")]
    if any(path.resolve() != path or not path.is_file() for path in binaries):
        raise ValueError(refused("STDIN_PINNED_EXECUTABLE_REQUIRED"))
    return [str(binaries[0]), "-d", str(root), "-f", str(config), "env", str(binaries[1]), "--stdin"]


REUSE = "REUSE_CERTIFIED_NO_LAKE"
UNKNOWN = "CERTIFICATE_EVIDENCE_UNKNOWN_NO_LAKE"


def verified_disposition(root, contract, row, module, source_files, alias):
    asset = contract["asset_id"]
    acceptance = lineage.protected_json(root, row["acceptance"])
    evidence = lineage.protected_json(root, acceptance["environment_evidence"])
    snapshot = evidence["snapshot"]
    if (snapshot["asset_id"] != asset or snapshot["snapshot_sha256"] != acceptance["snapshot_sha256"]
            or evidence["asset_id"] != asset or evidence["contract_sha256"] != acceptance["contract_sha256"]):
        raise ValueError("HISTORICAL_CERTIFICATE_SUBJECT")
    required = evidence["environment"]["dependency_tree"]["required_modules"]
    if module and module not in required and module not in contract["modules"]:
        return ""  # Merely loaded by an inspector, outside the paid kernel closure.
    # Permit only a demonstrated change to the requested node or its own import path.
    # A stale review, a missing receipt, or unrelated siblings never justify recompiling it.
    if module and not alias:
        observed = snapshot["files"]
        relevant = {p.relative_to(root).as_posix() for p in source_files}
        relevant.update(("lean-toolchain", "lake-manifest.json", "lakefile.toml"))
        for path in relevant:
            if path in observed and hashlib.sha256((root / path).read_bytes()).hexdigest() != observed[path]:
                return ""
        artifact = root / ".lake/build/lib/lean" / native_module_path(module).with_suffix(".olean")
        if not artifact.exists() and native_module_path(module).as_posix() in observed:
            return ""
    result = portfolio.asset_check(root, asset, profile=portfolio.PROFILE,
                                  contract_sha256=portfolio.canonical_hash(contract),
                                  scope_sha256=portfolio.canonical_hash(contract["accepted_scope"]))
    if result["asset_reuse_ready"] is True and not result["blockers"]:
        if alias:
            return "DUPLICATE_CERTIFIED_SOURCE_NO_LAKE:" + module + ":" + asset
        return REUSE + ":" + asset + ":" + result["scope_sha256"]
    reasons = result["blockers"] or result["current_asset_evidence"].get("reasons") or ["UNRESOLVED"]
    return UNKNOWN + ":" + asset + ":" + str(reasons[0])


def certified_disposition(root, kind, target, files, source_files):
    """A receipt can suppress a duplicate request. It never certifies a new leaf."""
    root = Path(root).resolve()
    # One disposition call only. Every visit still resolves and reads the actual
    # source, hashes the exact text supplied to the existing lexer, and checks
    # aggregate/alias rules. Only immutable parsed import edges are reused.
    headers = {}
    def read_imports(source, source_sha):
        if source_sha not in headers:
            headers[source_sha] = tuple(local_imports(source))
        return headers[source_sha]
    try:
        certs = portfolio.read_rows_strict(root, portfolio.CERTIFICATES, "asset_id")
        all_contracts = portfolio.read_json_strict(root, portfolio.PORTFOLIO)["assets"]
        contracts = {c["asset_id"]: c for c in all_contracts}
        if not set(certs) <= set(contracts):
            raise ValueError("REGISTERED_CONTRACT_MISSING")
        source = (root / files[0]).resolve()
        rel = source.relative_to(root)
        name = ".".join(rel.with_suffix("").parts)
        artifact = root / ".lake/build/lib/lean" / rel.with_suffix(".olean")
        source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
        pending = ""
        for asset, row in certs.items():
            c = contracts[asset]
            module = ""
            alias = False
            if kind == "BASIS_REPLAY":
                if asset != target:
                    continue
            else:
                direct = set(c["modules"]) | set(c.get("artifact_generation", {}).get("producer_modules", {}))
                if name in direct:
                    module = name
                else:
                    for old in direct:
                        path = root / native_module_path(old)
                        if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == source_sha:
                            module, alias = old, True
                            break
                    if not module and not artifact.exists():
                        continue
                    if not module:
                        candidates = _inspect_sources(root, [native_module_path(m) for m in c["modules"]],
                                                      read_imports=read_imports)
                        if source not in candidates:
                            continue
                        module = name
            try:
                disposition = verified_disposition(root, c, row, module, source_files, alias)
            except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
                disposition = UNKNOWN + ":" + asset + ":" + str(exc)
            if disposition and not disposition.startswith(UNKNOWN):
                return disposition
            pending = pending or disposition
        return pending
    except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        return UNKNOWN + ":" + str(exc)




def intent_reason(root, kind, target):
    reason = static_intent_reason(kind, target)
    if reason:
        return reason
    try:
        if kind == "LAKE_MODULE":
            files = [native_module_path(target)]
        elif kind in {"LEAN_FILE", "LEAN_FRESH_ARTIFACT"}:
            relative = PurePosixPath(target.replace("\\", "/"))
            if (relative.is_absolute() or relative.suffix.lower() != ".lean"
                    or ".." in relative.parts or ":" in target):
                return refused("UNSCOPED_LEAN_FILE")
            files = [Path(relative)]
        elif kind == "BASIS_REPLAY":
            if target == EXTERNAL_REPLAY:
                # Its established validator checks a fixed, scoped external Lean frontend.
                return ""
            load_asset = _static_basis_replay.load_asset
            files = [native_module_path(m) for m in load_asset(Path(root), target)["contract"]["modules"]]
            if not files:
                return refused("UNSCOPED_REPLAY")
        else:
            return refused("UNSCOPED_INTENT")
        source_files = inspect_sources(root, files)
        if kind == "LAKE_MODULE":
            reason = _direct_native_scheduler_reason(Path(root).resolve(), source_files)
            if reason:
                return reason
        return certified_disposition(root, kind, target, files, source_files)
    except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
        return refused(str(exc))


# The scope guard is already in the authenticated active runner vector.
















def _direct_native_scheduler_reason(root, sources):
    import sqlite3
    from contextlib import closing
    target = "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean"
    module = "FinitePGroups.FrontierR4.PGroupSelfUpperRestrictionWitness"
    for derived in sorted(NATIVE_DERIVED):
        if root/derived in sources:
            return "DIRECT_LEAF_NATIVE_RECIPE_REQUIRED:" + derived.removesuffix(".lean").replace("/",".")
    if root / target not in sources:
        candidates={p.relative_to(root).as_posix() for p in sources if p.is_relative_to(root)}
        if any(native_candidate(p) for p in candidates):
            matches=sorted(native_registrations(root,targets=candidates))
            if matches:
                return "DIRECT_LEAF_NATIVE_RECIPE_REQUIRED:"+matches[0].removesuffix(".lean").replace("/",".")
            # The immutable successful row still protects an untraced output if a registration is unavailable.
            dbpath=root/".coord/state.sqlite"
            if dbpath.is_file():
                try:
                    with closing(sqlite3.connect(dbpath.as_uri()+"?mode=ro",uri=True)) as db:
                        produced={x[0] for x in db.execute("SELECT validated_target FROM builds WHERE build_kind='LEAN_FRESH_ARTIFACT' AND state='DONE' AND exit_code=0")}
                    paid=sorted(candidates.intersection(produced)-{_NATIVE_LEGACY_FRESH})
                    if paid:
                        return "DIRECT_LEAF_PREBUILT_NO_LAKE_SCHEDULER:"+paid[0].removesuffix(".lean").replace("/",".")
                except sqlite3.Error as exc:
                    return refused("DIRECT_LEAF_LEDGER:"+type(exc).__name__)
        return ""
    try:
        with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
            failed = db.execute("SELECT 1 FROM builds WHERE build_id=? AND build_kind='LAKE_MODULE' AND "
                                "validated_target=? AND state='FAILED' AND source_fingerprint=?",
                                ("B-20261119T072717Z-bb786382", module,
                                 "6f53f5125ddf7ea20d17c14078a77bbaf17634d3953cdb3328ad1ee063ef9006")).fetchone()
            prior = db.execute("SELECT 1 FROM builds WHERE build_kind='LEAN_FRESH_ARTIFACT' AND validated_target=? "
                               "AND state='DONE' AND exit_code=0 LIMIT 1", (target,)).fetchone()
    except sqlite3.Error as exc:
        return refused("DIRECT_LEAF_LEDGER:" + type(exc).__name__)
    if prior or (root/".lake/build/lib/lean"/Path(target).with_suffix(".olean")).is_file():
        return "DIRECT_LEAF_PREBUILT_NO_LAKE_SCHEDULER:" + module
    return "DIRECT_LEAF_NATIVE_RECIPE_REQUIRED:" + module if failed else ""
