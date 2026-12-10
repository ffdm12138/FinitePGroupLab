#!/usr/bin/env python3
"""Lean audit coordination, native axiom checks and theorem receipts.

Pure Lean syntax/index state belongs to lean_source_index. Signature, conclusion
and assumption checks belong to lean_signature_audit. The actual public model
aliases below also resolve previously written LeanBinder/LeanDeclaration pickles.
This owner retains native gates, dependency closure and receipt issuance.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

if __package__:
    from . import full_build_guard_r12, stdin_query_runner_r12 as query_runner
    from . import lean_resource_lock as _resource_lock
    from . import lean_source_index as source_index
    from .lean_source_index import (
        ROOT, LEAN_RESERVED_WORDS, LeanBinder, LeanDeclaration, LeanEnvironmentIndex)
    from .lean_signature_audit import (
        ProofTerminalStatus, TERMINAL_PROOF_STATUSES, DISQUALIFIED_NAME_PATTERNS, audit_declaration_signature)
else:
    import full_build_guard_r12, stdin_query_runner_r12 as query_runner
    import lean_resource_lock as _resource_lock
    import lean_source_index as source_index
    from lean_source_index import (
        ROOT, LEAN_RESERVED_WORDS, LeanBinder, LeanDeclaration, LeanEnvironmentIndex)
    from lean_signature_audit import (
        ProofTerminalStatus, TERMINAL_PROOF_STATUSES, DISQUALIFIED_NAME_PATTERNS, audit_declaration_signature)


import lean_inspector as _static_lean_inspector


# Red-flag patterns in declaration names

# Red-flag keywords in binder types indicating debt or oracles

# Notes strings that forbid terminal FULL status
NOTES_FORBIDDEN_TERMINAL = [
    "NOT VERIFIED",
    "NOT 3.",
    "NOT 2.",
    "OPEN",
    "EXACT_GAP",
    "Remaining",
    "未 Lean 化",
    "external theorem missing",
    "do not invent",
    "GHOST",
    "unadjudicated",
    "SEMANTIC_EQUIVALENCE_GATE FAIL",
    "BLOCKED_EXTERNAL",
]

STANDARD_TYPECLASSES = {
    "Group", "Finite", "Fintype", "Fact", "Nat.Prime", "Prime",
    "IsPGroup", "Mul", "Add", "CommGroup", "DecidableEq",
    "IsMulCommutative", "Subsingleton",
}


def audit_notes_consistency(notes: str, terminal_status: str) -> Tuple[bool, List[str]]:
    """Verify bidirectional consistency between human notes and machine status."""
    flags = []
    if terminal_status == ProofTerminalStatus.SOURCE_PROOF_FULL.value:
        for kw in NOTES_FORBIDDEN_TERMINAL:
            if kw.lower() in notes.lower():
                flags.append(f"notes_contain_unverified_flag('{kw}')")
    elif terminal_status in (
        ProofTerminalStatus.APPLICATION_DOMAIN_PROOF_FULL.value,
        ProofTerminalStatus.CORRECTED_SOURCE_PROOF_FULL.value,
    ):
        for kw in NOTES_FORBIDDEN_TERMINAL:
            if kw.lower() in ("not verified", "not 3.", "not 2."):
                continue
            if kw.lower() in notes.lower():
                flags.append(f"notes_contain_unverified_flag('{kw}')")
    elif terminal_status in (
        ProofTerminalStatus.KERNEL_REFUTED.value,
        ProofTerminalStatus.SOURCE_REFUTED_WITH_KERNEL_CE.value,
    ):
        pass
    return len(flags) == 0, flags


def trace_lean_declaration_dependencies(
    decl_name_or_list: str | List[str],
    index: Optional[LeanEnvironmentIndex] = None,
) -> Tuple[bool, List[str], Set[str]]:
    """Trace actual declaration dependencies within the project using iterative BFS."""
    if index is None:
        index = source_index.GLOBAL_LEAN_INDEX
    index.index_repo()

    if isinstance(decl_name_or_list, str):
        names = [d.strip() for d in decl_name_or_list.split(";") if d.strip()]
    else:
        names = decl_name_or_list

    visited: Set[str] = set()
    queue: deque[str] = deque()
    issues: List[str] = []

    if not names:
        issues.append("empty_declaration_root_set")

    for name in names:
        d = index.find_declaration(name)
        if d is None:
            # Unknown or ambiguous input cannot certify an empty dependency
            # closure. Upstream signature/kernel gates remain unchanged.
            issues.append(f"unresolved_declaration_root:{name}")
            continue
        if d:
            queue.append(d.name)
            visited.add(d.name)
            if d.has_sorry:
                issues.append(f"sorry_in_declaration:{d.name}")
            if d.kind in ("axiom", "opaque"):
                issues.append(f"custom_axiom_in_declaration:{d.name}")
            for pat in DISQUALIFIED_NAME_PATTERNS:
                if re.search(pat, d.name):
                    issues.append(f"debt_in_declaration:{d.name}")

    while queue:
        curr_name = queue.popleft()
        curr_decl = index.decls.get(curr_name)
        if not curr_decl:
            continue

        if curr_decl.has_sorry and f"sorry_in_declaration:{curr_decl.name}" not in issues:
            issues.append(f"sorry_in_dependency:{curr_decl.name}")

        if curr_decl.kind in ("axiom", "opaque"):
            issue_str = f"custom_axiom_in_dependency:{curr_decl.name}"
            if issue_str not in issues:
                issues.append(issue_str)

        for pat in DISQUALIFIED_NAME_PATTERNS:
            issue_str = f"debt_in_dependency:{curr_decl.name}"
            if re.search(pat, curr_decl.name) and issue_str not in issues:
                issues.append(issue_str)

        curr_allowed = index.import_closure.get(curr_decl.file_path, {curr_decl.module})
        tokens = set(re.findall(r"\b[A-Za-z0-9_]+\b", curr_decl.body))
        for tok in tokens:
            if len(tok) < 3 or tok.lower() in LEAN_RESERVED_WORDS or tok == curr_decl.short_name:
                continue
            candidates = index.short_to_decls.get(tok, [])
            for cand in candidates:
                if cand.module in curr_allowed and cand.name not in visited:
                    visited.add(cand.name)
                    queue.append(cand.name)

    return (len(issues) == 0), issues, visited


def determine_machine_status(
    row: Dict[str, Any],
    index: Optional[LeanEnvironmentIndex] = None,
) -> str:
    """Pure machine reconstruction of terminal/non-terminal status.

    Does NOT depend on `proof_terminal_status` field.
    Reconstructs purely from:
    1. Verdicts / Counterexample findings.
    2. Lean declaration signature audit and dependency closure.
    3. Source type (TEXTBOOK_EXTERNAL vs THESIS_RESULT).
    """
    if index is None:
        index = source_index.GLOBAL_LEAN_INDEX
    index.index_repo()

    sdecl = row.get("source_prop_decl", "")
    pdecl = row.get("proof_decl", "")
    if isinstance(sdecl, (list, tuple)):
        sdecl = sdecl[0] if sdecl else ""
    if isinstance(pdecl, (list, tuple)):
        pdecl = pdecl[0] if pdecl else ""
    scope = row.get("proof_scope", "AS_STATED")
    verdict = row.get("semantic_verdict", "")
    stype = row.get("source_type", "")
    notes = row.get("notes", "")

    # 1. Counterexample refutations
    if verdict in ("REJECTED_AS_STATED", "REJECTED_BUT_BYPASSED") or scope == "COUNTEREXAMPLE":
        if sdecl and pdecl and verdict in ("REJECTED_AS_STATED", "REJECTED_BUT_BYPASSED"):
            counterexample = audit_declaration_signature(
                sdecl, pdecl, proof_scope="COUNTEREXAMPLE", notes=notes, index=index)
            ce_status = ProofTerminalStatus.SOURCE_REFUTED_WITH_KERNEL_CE.value
            if counterexample["is_terminal"] and counterexample["determined_status"] == ce_status:
                dep_ok, _, _ = trace_lean_declaration_dependencies(pdecl, index=index)
                notes_ok, _ = audit_notes_consistency(notes, ce_status)
                if dep_ok and notes_ok:
                    return ce_status
        return ProofTerminalStatus.PARTIAL_PROOF.value

    # 2. If no proof_decl provided
    if not pdecl:
        if stype == "TEXTBOOK_EXTERNAL":
            return ProofTerminalStatus.EXTERNAL_BLOCK.value
        return ProofTerminalStatus.OPEN.value

    # 3. Audit proof declaration
    decl_audit = audit_declaration_signature(sdecl, pdecl, proof_scope=scope, notes=notes, index=index)
    dep_ok, dep_issues, _ = trace_lean_declaration_dependencies(pdecl, index=index)
    notes_ok, _ = audit_notes_consistency(notes, decl_audit["determined_status"])

    # B01: definition-interface locks may legitimately name the same decl for
    # source and proof; they are not proof-terminal and must keep their status.
    if (
        str(row.get("source_type") or "") == "THESIS_DEF"
        and str(row.get("proof_terminal_status") or "") == "DEFINITION_INTERFACE_LOCKED"
        and sdecl
        and sdecl == pdecl
    ):
        return ProofTerminalStatus.DEFINITION_INTERFACE_LOCKED.value

    FULL_SEMANTIC_VERDICTS = {
        "VERIFIED_AS_STATED",
        "VERIFIED_ON_APPLICATION_DOMAIN",
        "CORRECTED_SOURCE",
        "RECONSTRUCTED",
        "REJECTED_AS_STATED",
        "REJECTED_BUT_BYPASSED",
    }
    if decl_audit["is_terminal"] and dep_ok and notes_ok and verdict in FULL_SEMANTIC_VERDICTS:
        return decl_audit["determined_status"]

    # If audit was not terminal:
    # An explicit external boundary on a THESIS row is only EXTERNAL_BLOCK
    # when the row itself names a blocked-external dependency; otherwise the
    # machine falls through to PARTIAL_PROOF so a hidden debt cannot be
    # disguised as an external pause.
    if stype == "TEXTBOOK_EXTERNAL":
        return ProofTerminalStatus.EXTERNAL_BLOCK.value
    row_status = str(row.get("proof_terminal_status", "") or "")
    if row_status == ProofTerminalStatus.EXTERNAL_BLOCK.value:
        matrix = row.get("completion_matrix")
        matrix = matrix if isinstance(matrix, dict) else {}
        residual_blob = " ".join(str(matrix.get(k) or "") for k in
                                 ("root_debt", "missing_dependency_edge", "next_minimal_attack"))
        if "BLOCKED_EXTERNAL" in residual_blob.upper():
            return ProofTerminalStatus.EXTERNAL_BLOCK.value
    if decl_audit["determined_status"] == ProofTerminalStatus.CONDITIONAL_REDUCTION.value:
        return ProofTerminalStatus.PARTIAL_PROOF.value
    return ProofTerminalStatus.PARTIAL_PROOF.value


ALLOWED_KERNEL_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
_KERNEL_AXIOMS_CACHE: Dict[str, Tuple[bool, List[str], List[str]]] = {}
_KERNEL_AXIOMS_KEY_SCHEMA = "KERNEL_AXIOMS_KEY_V1"


def _file_sha256(path: Optional[Path]) -> str:
    if path is None:
        return ""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _toolchain_digest(root: Path = ROOT) -> str:
    """Digest of the toolchain and dependency lock a kernel verdict rests on."""
    h = hashlib.sha256()
    for rel in ("lean-toolchain", "lake-manifest.json", "lakefile.toml", "lakefile.lean"):
        h.update(rel.encode("utf-8"))
        h.update((_file_sha256(root / rel) or "<absent>").encode("utf-8"))
    return h.hexdigest()


def kernel_axioms_cache_key(
    proof_decl: str,
    p_decl: Any = None,
    index: Optional["LeanEnvironmentIndex"] = None,
    root: Path = ROOT,
) -> str:
    """Content key for a kernel-axiom verdict.

    B02 / P0-02.  The key binds a verdict to the declaration's *current* proof
    body, its host source file, the toolchain/dependency lock, and the
    transitive local import closure -- not merely to the declaration name and
    type signature.  Reusing a verdict across any of those changes is exactly
    the signature-only false positive in which mutating a proof body from
    ``by trivial`` to ``by exact auditor_missing_proof`` still returned
    ``PASS_TERMINAL_CERTIFIED``.
    """
    h = hashlib.sha256()
    h.update(_KERNEL_AXIOMS_KEY_SCHEMA.encode("utf-8"))
    h.update(proof_decl.encode("utf-8"))
    h.update(_toolchain_digest(root).encode("utf-8"))
    if p_decl is not None:
        host_rel = str(getattr(p_decl, "file_path", "") or "")
        h.update(str(getattr(p_decl, "module", "")).encode("utf-8"))
        h.update(str(getattr(p_decl, "raw_signature", "")).encode("utf-8"))
        h.update(str(getattr(p_decl, "body", "")).encode("utf-8"))
        h.update(host_rel.encode("utf-8"))
        h.update((_file_sha256(root / host_rel) if host_rel else "<no-host>").encode("utf-8"))
        if index is not None and host_rel:
            for mod in sorted(index.import_closure.get(host_rel, {host_rel})):
                rel = index.mod_to_file.get(mod, "")
                h.update(mod.encode("utf-8"))
                h.update((_file_sha256(root / rel) if rel else "<no-file>").encode("utf-8"))
    return h.hexdigest()


def extract_paper_source_excerpt(row: Dict[str, Any], root: Path = ROOT) -> Tuple[str, str, str, str]:
    """Extract source paper file relative path, line range, text excerpt, and file sha256."""
    lit = str(row.get("source_literal") or "").strip()
    loc = str(row.get("source_location") or "").strip()
    m = re.match(r"^([^:]+):L(\d+)-L(\d+)", lit)
    if m:
        rel_file = m.group(1)
        start_l = int(m.group(2))
        end_l = int(m.group(3))
        file_path = root / rel_file
        if file_path.is_file():
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            excerpt = "\n".join(lines[start_l - 1:end_l])
            file_sha = hashlib.sha256(file_path.read_bytes()).hexdigest()
            return rel_file, f"L{start_l}-L{end_l}", excerpt, file_sha
    return "", loc, lit, ""


def _run_axiom_subprocess(root: Path, lean_input: str) -> subprocess.CompletedProcess:
    """Shared resource admission for individual and batched axiom checks."""
    def scope_reason():
        return full_build_guard_r12.stdin_scope_reason(root, lean_input, "axioms")
    reason = scope_reason()
    if reason:
        raise _resource_lock.LockError(reason)
    try:
        cmd = full_build_guard_r12.stdin_command(root)
    except (OSError, ValueError) as exc:
        raise _resource_lock.LockError(f"STDIN_RESOURCE_DENIED:{exc}") from exc
    lock_path = root / "tools" / "coordinator" / ".lean_resource.lock"
    try:
        receipt = _resource_lock.acquire(lock_path, f"{os.getpid()}:AXIOM")
    except (OSError, ValueError) as exc:
        raise _resource_lock.LockError(
            "KERNEL_AXIOM_RESOURCE_DENIED:" + type(exc).__name__ + ":" + str(exc)) from exc
    if receipt is None:
        raise _resource_lock.LockError("KERNEL_AXIOM_RESOURCE_BUSY")
    reason = scope_reason()
    if reason:
        released = _resource_lock.release(lock_path, receipt)
        raise _resource_lock.LockError(reason if released else reason + ":RESOURCE_RELEASE_FAILED")
    terminal = False
    released = False
    proc = None
    error = None
    try:
        proc = query_runner._run_validated(cmd, input=lean_input, cwd=str(root), timeout=180)
        terminal = True
    except BaseException as exc:
        error = exc
        terminal = isinstance(exc, (query_runner.NotStarted, query_runner.QueryTimeout, query_runner.QueryStopped))
    finally:
        if terminal:
            released = _resource_lock.release(lock_path, receipt)
    if error is not None:
        if not isinstance(error, Exception):
            raise error
        resource_note = ("" if released else
                         ";resource_release_failed" if terminal else
                         ";resource_retained:child_quiescence_unknown")
        stream_note = ""
        if isinstance(error, (subprocess.TimeoutExpired, query_runner.QueryStopped)):
            out = error.stdout or ""
            err = error.stderr or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            stream_note = (";actual_child_returncode=" + str(getattr(error, "native_returncode", "UNKNOWN"))
                           + ";partial_child_stdout="
                           + out + ";partial_child_stderr=" + err)
        resource_error = isinstance(error, (query_runner.NotStarted, query_runner.QueryStopped))
        error_type = RuntimeError if released and not resource_error else _resource_lock.LockError
        raise error_type(type(error).__name__ + ":" + str(error)
                         + stream_note + resource_note) from error
    if not released:
        raise _resource_lock.LockError(
            "KERNEL_AXIOM_RESOURCE_RELEASE_FAILED;actual_child_returncode="
            + str(proc.returncode) + ";actual_child_stdout=" + (proc.stdout or "")
            + ";actual_child_stderr=" + (proc.stderr or ""))
    return proc


def audit_declaration_kernel_axioms(
    proof_decl: str,
    index: Optional[LeanEnvironmentIndex] = None,
    root: Path = ROOT,
) -> Tuple[bool, List[str], List[str]]:
    """Execute Lean `#print axioms` to verify declaration depends only on standard kernel axioms.

    B02 / P0-02.  Fails *closed*: a missing declaration, an unavailable Lean
    environment, an unparseable result, or a subprocess error is never reported
    as ``clean`` -- it returns ``(False, [reason], [])``.  A cached verdict is
    reused only under the full content key (proof body, host file, toolchain,
    transitive closure), so changing a proof body invalidates it.
    """
    if index is None:
        index = source_index.GLOBAL_LEAN_INDEX
    index.index_repo()

    p_decl = index.find_declaration(proof_decl)
    if not p_decl:
        return False, [f"declaration_not_found:{proof_decl}"], []

    cache_key = kernel_axioms_cache_key(proof_decl, p_decl, index, root)
    if cache_key in _KERNEL_AXIOMS_CACHE:
        return _KERNEL_AXIOMS_CACHE[cache_key]

    if hasattr(p_decl, "kernel_axioms") and p_decl.kernel_axioms is not None:
        axs = list(p_decl.kernel_axioms)
        issues = [f"disallowed_kernel_axiom:{ax}" for ax in axs if ax not in ALLOWED_KERNEL_AXIOMS]
        res = (len(issues) == 0, issues, axs)
        _KERNEL_AXIOMS_CACHE[cache_key] = res
        return res

    # Fast path: reuse an on-disk receipt when it is bound to this exact content
    # key.  A registry FQDN correction (same elaborated signature/body text) may
    # change the name without changing the kernel term, so a matching
    # proof_type_hash is also accepted as historical kernel evidence.
    receipts_dir = root / "docs" / "architecture" / "receipts" / "theorems"
    live_type_hash = hashlib.sha256((p_decl.raw_signature or "").encode("utf-8")).hexdigest()
    if receipts_dir.is_dir():
        for rec_path in receipts_dir.glob("*.json"):
            try:
                rec_data = json.loads(rec_path.read_text(encoding="utf-8"))
                ka = rec_data.get("kernel_axioms") or {}
                if not ka.get("clean", False):
                    continue
                key_ok = bool(cache_key) and rec_data.get("kernel_axioms_key") == cache_key
                name_ok = rec_data.get("proof_decl") == proof_decl
                if name_ok and key_ok:
                    axs = list(ka.get("axioms", []))
                    issues = [f"disallowed_kernel_axiom:{ax}" for ax in axs if ax not in ALLOWED_KERNEL_AXIOMS]
                    res = (len(issues) == 0, issues, axs)
                    _KERNEL_AXIOMS_CACHE[cache_key] = res
                    return res
            except Exception:
                pass

    lake_exists = (root / "lakefile.toml").is_file() or (root / "lakefile.lean").is_file()
    decl_file = root / p_decl.file_path
    if not lake_exists or not decl_file.is_file():
        # No Lean environment means no kernel evidence -- not "clean".
        res = (
            False,
            [f"kernel_axioms_environment_unavailable:lake={lake_exists},host_file={decl_file.is_file()}"],
            [],
        )
        _KERNEL_AXIOMS_CACHE[cache_key] = res
        return res

    lean_input = f"import {p_decl.module}\n#print axioms {proof_decl}\n"

    try:
        proc = _run_axiom_subprocess(root, lean_input)
    except _resource_lock.LockError as exc:
        # Resource contention/uncertainty is transient, not a cached axiom verdict.
        return False, [f"kernel_axiom_resource_error:{exc}"], []
    except Exception as exc:
        res = (False, [f"kernel_axiom_subprocess_error:{exc}"], [])
        _KERNEL_AXIOMS_CACHE[cache_key] = res
        return res

    if proc.returncode != 0:
        res = (False, ["lean_process_failed;actual_child_returncode="
                       + str(proc.returncode) + ";actual_child_stdout=" + (proc.stdout or "")
                       + ";actual_child_stderr=" + (proc.stderr or "")], [])
        _KERNEL_AXIOMS_CACHE[cache_key] = res
        return res

    output = proc.stdout
    axioms: List[str] = []
    dep_match = re.search(r"'([^']+)'\s+depends on axioms:\s*\[(.*?)\]", output, re.DOTALL)
    none_match = re.search(r"'([^']+)'\s+does not depend on any axioms", output)

    if dep_match:
        axioms = [a.strip() for a in dep_match.group(2).split(",") if a.strip()]
    elif none_match:
        axioms = []
    else:
        res = (False, [f"kernel_axioms_unparseable_output:{output.strip()[:200]}"], [])
        _KERNEL_AXIOMS_CACHE[cache_key] = res
        return res

    issues = []
    for ax in axioms:
        if ax not in ALLOWED_KERNEL_AXIOMS:
            issues.append(f"disallowed_kernel_axiom:{ax}")

    res = (len(issues) == 0, issues, axioms)
    _KERNEL_AXIOMS_CACHE[cache_key] = res
    return res


def prewarm_kernel_axioms_cache(
    rows: List[Dict[str, Any]],
    index: Optional[LeanEnvironmentIndex] = None,
    root: Path = ROOT,
) -> None:
    """Pre-warm kernel axioms cache for all claimed terminal rows in one batched Lean invocation."""
    if index is None:
        index = source_index.GLOBAL_LEAN_INDEX
    index.index_repo()

    pdecls_to_query = []
    receipts_dir = root / "docs" / "architecture" / "receipts" / "theorems"
    on_disk_receipts: Dict[Tuple[str, str], List[str]] = {}
    if receipts_dir.is_dir():
        for rec_path in receipts_dir.glob("*.json"):
            try:
                rec_data = json.loads(rec_path.read_text(encoding="utf-8"))
                pdec = rec_data.get("proof_decl")
                kkey = rec_data.get("kernel_axioms_key")
                ka = rec_data.get("kernel_axioms") or {}
                if pdec and kkey and ka.get("clean", False):
                    on_disk_receipts[(pdec, kkey)] = list(ka.get("axioms", []))
            except Exception:
                pass

    for r in rows:
        pdecl_name = r.get("proof_decl", "")
        if isinstance(pdecl_name, (list, tuple)):
            pdecl_name = pdecl_name[0] if pdecl_name else ""
        status = r.get("proof_terminal_status", "")
        if status in TERMINAL_PROOF_STATUSES and pdecl_name:
            p_obj = index.find_declaration(pdecl_name)
            if not p_obj or not (root / p_obj.file_path).is_file():
                continue
            key = kernel_axioms_cache_key(pdecl_name, p_obj, index, root)
            if key in _KERNEL_AXIOMS_CACHE:
                continue
            if (pdecl_name, key) in on_disk_receipts:
                axs = on_disk_receipts[(pdecl_name, key)]
                issues = [f"disallowed_kernel_axiom:{ax}" for ax in axs if ax not in ALLOWED_KERNEL_AXIOMS]
                _KERNEL_AXIOMS_CACHE[key] = (len(issues) == 0, issues, axs)
                continue
            pdecls_to_query.append((p_obj.module, pdecl_name, key))

    if not pdecls_to_query:
        return

    lake_exists = (root / "lakefile.toml").is_file() or (root / "lakefile.lean").is_file()
    if not lake_exists:
        return

    name_to_key = {d: k for _, d, k in pdecls_to_query}
    modules = sorted(set(m for m, _, _ in pdecls_to_query))
    imports = "\n".join(f"import {m}" for m in modules)
    prints = "\n".join(f"#print axioms {d}" for _, d, _ in pdecls_to_query)
    lean_input = f"{imports}\n{prints}\n"

    try:
        proc = _run_axiom_subprocess(root, lean_input)
        if proc.returncode != 0:
            print("KERNEL_AXIOMS_PREWARM_CHILD_FAILED=" + json.dumps({
                "returncode": proc.returncode, "stdout": proc.stdout,
                "stderr": proc.stderr}, ensure_ascii=False), file=sys.stderr)
            return
        if proc.returncode == 0:
            output = proc.stdout
            for m in re.finditer(r"'([^']+)'\s+depends on axioms:\s*\[(.*?)\]", output, re.DOTALL):
                d_name = m.group(1)
                axs = [a.strip() for a in m.group(2).split(",") if a.strip()]
                issues = [f"disallowed_kernel_axiom:{ax}" for ax in axs if ax not in ALLOWED_KERNEL_AXIOMS]
                _KERNEL_AXIOMS_CACHE[name_to_key.get(d_name, d_name)] = (len(issues) == 0, issues, axs)
            for m in re.finditer(r"'([^']+)'\s+does not depend on any axioms", output):
                d_name = m.group(1)
                _KERNEL_AXIOMS_CACHE[name_to_key.get(d_name, d_name)] = (True, [], [])
    except Exception as exc:
        print("KERNEL_AXIOMS_PREWARM_SKIPPED=" + str(exc), file=sys.stderr)


def generate_theorem_receipt(
    row: Dict[str, Any],
    index: Optional[LeanEnvironmentIndex] = None,
) -> Dict[str, Any]:
    """Generate an individual, machine-verifiable audit receipt for one monograph theorem node."""
    root = index.root if index else ROOT
    tid = row.get("theorem_id", "")
    sdecl_name = row.get("source_prop_decl", "")
    pdecl_name = row.get("proof_decl", "")
    if isinstance(sdecl_name, (list, tuple)):
        sdecl_name = sdecl_name[0] if sdecl_name else ""
    if isinstance(pdecl_name, (list, tuple)):
        pdecl_name = pdecl_name[0] if pdecl_name else ""
    scope = row.get("proof_scope", "AS_STATED")
    notes = row.get("notes", "")
    claimed_status = row.get("proof_terminal_status", "OPEN")

    decl_audit = audit_declaration_signature(sdecl_name, pdecl_name, proof_scope=scope, notes=notes, index=index)
    dep_ok, dep_issues, dep_closure = trace_lean_declaration_dependencies(pdecl_name, index=index)
    notes_ok, notes_flags = audit_notes_consistency(notes, claimed_status)

    p_decl = decl_audit["p_decl"]
    s_decl = decl_audit["s_decl"]

    # 1. Paper source text excerpt extraction and separate hash binding
    source_file, source_range, source_excerpt, source_file_sha = extract_paper_source_excerpt(row, root=root)
    source_excerpt_sha256 = hashlib.sha256(source_excerpt.encode("utf-8")).hexdigest()
    source_stmt_hash = source_excerpt_sha256
    lean_stmt_hash = hashlib.sha256(
        (s_decl.raw_signature if s_decl else "").encode("utf-8")
    ).hexdigest()
    proof_type_hash = hashlib.sha256(
        (p_decl.raw_signature if p_decl else pdecl_name).encode("utf-8")
    ).hexdigest()

    all_failures = list(decl_audit["failures"])
    if not dep_ok:
        all_failures.extend(dep_issues)
    if not notes_ok:
        all_failures.extend(notes_flags)

    # 2. Kernel-level axiom audit for terminal candidates
    kernel_axioms_ok = None
    kernel_axioms_issues: List[str] = []
    axioms_found: List[str] = []
    kernel_axioms_key = ""
    witness_info: Dict[str, Any] = {}
    witness_ok = True
    if claimed_status in TERMINAL_PROOF_STATUSES and pdecl_name and decl_audit["is_terminal"] and dep_ok and notes_ok:
        kernel_axioms_ok, kernel_axioms_issues, axioms_found = audit_declaration_kernel_axioms(
            pdecl_name, index=index, root=root
        )
        if p_decl is not None:
            key_index = index if index is not None else source_index.GLOBAL_LEAN_INDEX
            kernel_axioms_key = kernel_axioms_cache_key(pdecl_name, p_decl, key_index, root)
        if not kernel_axioms_ok:
            all_failures.extend(kernel_axioms_issues)

        # T01: Python is NOT the final authorizer. Terminal requires a Lean
        # contract witness (exact fill / CE / application) in the live env.
        try:
            check_contract_witness = _static_lean_inspector.check_contract_witness

            w = check_contract_witness(
                root,
                source_fqdn=sdecl_name,
                proof_fqdn=pdecl_name,
                source_module=(s_decl.module if s_decl else (sdecl_name.rsplit(".", 1)[0] if sdecl_name else "")),
                proof_module=(p_decl.module if p_decl else (pdecl_name.rsplit(".", 1)[0] if pdecl_name else "")),
                proof_file=(p_decl.file_path if p_decl else ""),
                proof_scope=scope,
                proof_target=(p_decl.target_type if p_decl else ""),
                proof_type=(p_decl.raw_signature if p_decl else ""),
                source_type=(s_decl.target_type if s_decl else ""),
            )
            witness_info = w.as_dict()
            witness_info.pop("checked_at", None)
            if w.status != "WITNESS_PASS":
                witness_ok = False
                err_join = ", ".join(w.errors[:2])
                all_failures.append(f"contract_witness_{w.status}({err_join})")
        except Exception as exc:  # noqa: BLE001
            witness_ok = False
            witness_info = {"status": "INVALID", "errors": [str(exc)]}
            all_failures.append(f"contract_witness_INVALID({exc})")

    # 3. Machine status reconstruction and strict terminal receipt verdict
    machine_status = determine_machine_status(row, index=index)
    is_terminal = decl_audit["is_terminal"] and dep_ok and notes_ok and kernel_axioms_ok and witness_ok

    if claimed_status not in TERMINAL_PROOF_STATUSES:
        receipt_verdict = "NON_TERMINAL_HONEST"
        final_terminal = False
    elif not is_terminal:
        all_failures.append(f"claimed_terminal_status_{claimed_status}_rejected_by_audit")
        receipt_verdict = "FAIL_TERMINAL_REJECTED"
        final_terminal = False
    else:
        receipt_verdict = "PASS_TERMINAL_CERTIFIED"
        final_terminal = True

    receipt = {
        "schema_version": "THEOREM_RECEIPT_V2",
        "theorem_id": tid,
        "source_literal": row.get("source_literal", ""),
        "source_location": row.get("source_location", ""),
        "source_file": source_file,
        "source_file_sha256": source_file_sha,
        "source_line_range": source_range,
        "source_excerpt_sha256": source_excerpt_sha256,
        "source_statement_hash": source_stmt_hash,
        "source_prop_decl": sdecl_name,
        "lean_statement_hash": lean_stmt_hash,
        "proof_decl": pdecl_name,
        "proof_type_hash": proof_type_hash,
        "proof_scope": scope,
        "claimed_status": claimed_status,
        "machine_determined_status": machine_status,
        "is_terminal": final_terminal,
        "receipt_verdict": receipt_verdict,
        "kernel_axioms": {
            "clean": kernel_axioms_ok,
            "axioms": axioms_found,
            "issues": kernel_axioms_issues,
        },
        "kernel_axioms_key": kernel_axioms_key,
        "contract_witness": witness_info,
        "artifact_binding": witness_info.get("binding") if isinstance(witness_info, dict) else None,
        "assumption_delta": {
            "source_assumptions": decl_audit["source_assumptions"],
            "proof_assumptions": decl_audit["proof_assumptions"],
            "extra_assumptions": decl_audit["extra_assumptions"],
        },
        "dependency_closure": {
            "clean": dep_ok,
            "dependencies_scanned": len(dep_closure),
            "issues": dep_issues,
        },
        "notes_consistency": {
            "clean": notes_ok,
            "flags": notes_flags,
        },
        "failures": all_failures,
    }
    receipt_bytes = json.dumps(receipt, indent=2, sort_keys=True).encode("utf-8")
    receipt["receipt_sha256"] = hashlib.sha256(receipt_bytes).hexdigest()
    return receipt


def verify_theorem_receipt(receipt: Dict[str, Any], root: Path = ROOT) -> Tuple[bool, List[str]]:
    """Verify integrity of a theorem receipt (self-hash, schema, and source excerpt binding)."""
    issues: List[str] = []
    if receipt.get("schema_version") != "THEOREM_RECEIPT_V2":
        issues.append(f"invalid_schema_version:{receipt.get('schema_version')}")

    required_fields = ["schema_version", "theorem_id", "source_statement_hash", "proof_decl", "proof_type_hash", "kernel_axioms"]
    for rf in required_fields:
        if not receipt.get(rf):
            issues.append(f"missing_required_field:{rf}")
    if receipt.get("is_terminal"):
        if not receipt.get("artifact_binding"):
            issues.append("missing_artifact_binding_for_terminal")
        if not receipt.get("contract_witness"):
            issues.append("missing_contract_witness_for_terminal")

        # F03: strict schema validation for terminal receipts
        binding = receipt.get("artifact_binding")
        if not isinstance(binding, dict):
            issues.append(f"artifact_binding_not_dict:type={type(binding).__name__}")
        elif not binding.get("host_file_sha256"):
            issues.append("artifact_binding_missing_host_file_sha256")

        witness = receipt.get("contract_witness")
        if not isinstance(witness, dict):
            issues.append(f"contract_witness_not_dict:type={type(witness).__name__}")
        elif witness.get("status") != "WITNESS_PASS":
            issues.append(f"contract_witness_not_pass:{witness.get('status')}")
        elif not witness.get("witness_kind"):
            issues.append("contract_witness_missing_kind")
        elif not witness.get("elaborated_type_hash"):
            issues.append("contract_witness_missing_type_hash")

        kernel = receipt.get("kernel_axioms")
        if not isinstance(kernel, dict):
            issues.append(f"kernel_axioms_not_dict:type={type(kernel).__name__}")
        elif kernel.get("clean") is None:
            issues.append("kernel_axioms_clean_not_set")

    expected_self_sha = receipt.get("receipt_sha256", "")
    receipt_copy = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    computed_sha = hashlib.sha256(json.dumps(receipt_copy, indent=2, sort_keys=True).encode("utf-8")).hexdigest()
    if computed_sha != expected_self_sha:
        issues.append(f"receipt_sha256_mismatch:expected_{expected_self_sha}_got_{computed_sha}")

    # Check source file binding if source file is present
    source_file_rel = receipt.get("source_file", "")
    if source_file_rel:
        s_path = root / source_file_rel
        if not s_path.is_file():
            issues.append(f"source_file_missing:{source_file_rel}")
        else:
            file_bytes = s_path.read_bytes()
            curr_file_sha = hashlib.sha256(file_bytes).hexdigest()
            if curr_file_sha != receipt.get("source_file_sha256"):
                issues.append("source_file_sha256_mismatch")

            line_range = receipt.get("source_line_range", "")
            m = re.match(r"^L(\d+)-L(\d+)$", line_range)
            if m:
                start_l, end_l = int(m.group(1)), int(m.group(2))
                lines = file_bytes.decode("utf-8", errors="replace").splitlines()
                excerpt = "\n".join(lines[start_l - 1:end_l])
                curr_excerpt_sha = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
                if curr_excerpt_sha != receipt.get("source_excerpt_sha256"):
                    issues.append("source_excerpt_sha256_mismatch")
                curr_stmt_hash = curr_excerpt_sha
                if curr_stmt_hash != receipt.get("source_statement_hash"):
                    issues.append("source_statement_hash_mismatch")

    # T02: artifact / closure binding must still match the live tree.
    binding = receipt.get("artifact_binding")
    if isinstance(binding, dict) and binding.get("host_file_sha256"):
        try:
            verify_artifact_binding = _static_lean_inspector.verify_artifact_binding

            ok_bind, bind_issues = verify_artifact_binding(binding, root=root)
            if not ok_bind:
                issues.extend(bind_issues)
        except Exception as exc:  # noqa: BLE001
            issues.append(f"artifact_binding_check_error:{exc}")

    wit = receipt.get("contract_witness")
    if receipt.get("is_terminal") and isinstance(wit, dict):
        if wit.get("status") != "WITNESS_PASS":
            issues.append(f"contract_witness_not_pass:{wit.get('status')}")

    return len(issues) == 0, issues


def generate_all_44_receipts(root: Path = ROOT) -> List[Dict[str, Any]]:
    theorems_path = root / "docs" / "registry" / "theorems.jsonl"
    rows = [json.loads(line) for line in theorems_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    index = LeanEnvironmentIndex(root)
    index.index_repo()

    prewarm_kernel_axioms_cache(rows, index=index, root=root)

    receipts_dir = root / "docs" / "architecture" / "receipts" / "theorems"
    receipts_dir.mkdir(parents=True, exist_ok=True)

    all_receipts = []
    for r in rows:
        rec = generate_theorem_receipt(r, index=index)
        all_receipts.append(rec)
        tid = r.get("theorem_id", "")
        out_file = receipts_dir / f"{tid}.json"
        out_file.write_text(json.dumps(rec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return all_receipts


if __name__ == "__main__":
    recs = generate_all_44_receipts()
    print(f"Generated {len(recs)} theorem receipts successfully.")
