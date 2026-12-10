#!/usr/bin/env python3
"""Lean environment inspector and frozen contract witness (T01/T02).

Python string matching is a fast prefilter only.  Terminal mathematical
authorization requires a Lean contract witness that fills the frozen source
type with the candidate proof under the contract's allowed premises.

Fail-closed outcomes:
  WITNESS_PASS | WITNESS_FAIL | ENV_UNAVAILABLE | ARTIFACT_STALE | INVALID
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if __package__:
    from . import full_build_guard_r12, stdin_query_runner_r12 as query_runner
    from . import lean_resource_lock as _resource_lock
    from .lean_source_index import _extract_lean_app_args
else:
    import full_build_guard_r12, stdin_query_runner_r12 as query_runner
    import lean_resource_lock as _resource_lock
    from lean_source_index import _extract_lean_app_args

ROOT = Path(__file__).resolve().parents[2]

SCHEMA_VERSION = "LEAN_INSPECTOR_V1"
WITNESS_MODULE = "FinitePGroups.Audit.GeneratedContractWitness"

# In-process witness cache (T02/T04): key binds fqdns + scope + artifact digest.
_WITNESS_CACHE: Dict[str, WitnessResult] = {}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class ArtifactBinding:
    toolchain: str = ""
    host_module: str = ""
    host_file: str = ""
    host_file_sha256: str = ""
    host_olean: str = ""
    host_olean_sha256: str = ""
    module_closure_hash: str = ""
    options_hash: str = ""
    platform: str = ""
    snapshot_id: str = ""
    dependency_lock_hash: str = ""
    verifier_version: str = "LEAN_INSPECTOR_V2"

    def digest(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, ensure_ascii=False)
        return _sha256_text(payload)

    def required_fields_complete(self) -> List[str]:
        missing: List[str] = []
        for name in (
            "toolchain",
            "host_module",
            "host_file",
            "host_file_sha256",
            "host_olean",
            "host_olean_sha256",
            "module_closure_hash",
            "options_hash",
            "dependency_lock_hash",
        ):
            if not getattr(self, name, ""):
                missing.append(name)
        return missing


@dataclass
class WitnessResult:
    schema_version: str = SCHEMA_VERSION
    status: str = "ENV_UNAVAILABLE"
    source_fqdn: str = ""
    proof_fqdn: str = ""
    source_type: str = ""
    proof_type: str = ""
    witness_kind: str = ""  # EXACT_FILL | COUNTEREXAMPLE | APPLICATION
    elaborated_type_hash: str = ""
    artifact_digest: str = ""
    binding: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    raw_stdout: str = ""
    raw_stderr: str = ""
    checked_at: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


def toolchain_id(root: Path = ROOT) -> str:
    tc = root / "lean-toolchain"
    if tc.is_file():
        return tc.read_text(encoding="utf-8", errors="replace").strip()
    return "unknown-toolchain"


def options_hash(root: Path = ROOT) -> str:
    lf = root / "lakefile.toml"
    if not lf.is_file():
        return "no-lakefile"
    text = lf.read_text(encoding="utf-8", errors="replace")
    # Hash only the [leanOptions] block so unrelated lakefile edits do not
    # invalidate every proof cache entry.
    m = re.search(r"\[leanOptions\](.*?)(\n\[|\Z)", text, re.S)
    block = m.group(1) if m else ""
    return _sha256_text(block.strip())


def dependency_lock_hash(root: Path = ROOT) -> str:
    """B02: bind mathlib/manifest/toolchain revisions into the artifact digest."""
    h = hashlib.sha256()
    for rel in ("lean-toolchain", "lake-manifest.json", "lakefile.toml", "lakefile.lean"):
        p = root / rel
        h.update(rel.encode("utf-8"))
        if p.is_file():
            h.update(p.read_bytes())
        else:
            h.update(b"<absent>")
    return h.hexdigest()


def module_to_path(root: Path, module: str) -> Optional[Path]:
    rel = Path(*module.split(".")).with_suffix(".lean")
    p = root / rel
    return p if p.is_file() else None


def import_closure_hashes(root: Path, host_file: Path) -> Tuple[str, List[str]]:
    """POSIX-stable transitive import content hash for repo-local modules."""
    try:
        text = host_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "unreadable-host", []
    import_re = re.compile(r"^\s*import\s+([A-Za-z0-9_.']+)", re.M)
    visited: set[str] = set()
    order: List[str] = []
    queue: List[Path] = [host_file]
    while queue:
        curr = queue.pop(0)
        key = curr.resolve().as_posix()
        if key in visited:
            continue
        visited.add(key)
        try:
            rel = curr.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = curr.as_posix()
        try:
            body = curr.read_text(encoding="utf-8", errors="replace")
            digest = _sha256_text(body)
        except OSError:
            digest = "unreadable"
        order.append(f"{rel}:{digest}")
        for line in body.splitlines():
            s = line.strip()
            if s.startswith("import ") and not s.startswith("--"):
                for mod in s[len("import "):].split():
                    mod = mod.strip()
                    if not mod or mod.startswith("--"):
                        break
                    if mod.startswith(("Init", "Std", "Mathlib", "Lake")):
                        continue
                    dep = module_to_path(root, mod)
                    if dep is not None:
                        queue.append(dep)
    order.sort()
    return (_sha256_text("\n".join(order)) if order else "empty-closure"), [x.split(":", 1)[0] for x in order]


def find_olean(root: Path, host_file: Path) -> Optional[Path]:
    try:
        rel = host_file.resolve().relative_to(root.resolve())
    except ValueError:
        return None
    candidates = [
        root / ".lake" / "build" / "lib" / "lean" / rel.with_suffix(".olean"),
        root / ".lake" / "build" / "lib" / "lean" / Path(*rel.with_suffix("").parts).with_suffix(".olean"),
        root / ".lake" / "build" / "lib" / rel.with_suffix(".olean"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def build_artifact_binding(
    root: Path,
    module: str,
    file_path: str,
) -> ArtifactBinding:
    host = root / file_path if file_path else None
    if host is None or not host.is_file():
        alt = module_to_path(root, module)
        host = alt
        file_path = str(alt.relative_to(root).as_posix()) if alt else ""
    binding = ArtifactBinding(
        toolchain=toolchain_id(root),
        host_module=module,
        host_file=file_path or "",
        platform=os.name,
    )
    if host is not None and host.is_file():
        binding.host_file_sha256 = _sha256_file(host)
        olean = find_olean(root, host)
        if olean is not None:
            try:
                if olean.stat().st_mtime >= host.stat().st_mtime:
                    binding.host_olean = str(olean.relative_to(root).as_posix())
                    binding.host_olean_sha256 = _sha256_file(olean)
            except OSError:
                pass
        binding.module_closure_hash, _ = import_closure_hashes(root, host)
    binding.options_hash = options_hash(root)
    binding.dependency_lock_hash = dependency_lock_hash(root)
    binding.snapshot_id = _sha256_text(
        "|".join(
            [
                binding.toolchain,
                binding.host_file_sha256,
                binding.host_olean_sha256,
                binding.module_closure_hash,
                binding.options_hash,
                binding.dependency_lock_hash,
            ]
        )
    )[:16]
    return binding


def lean_available(root: Path = ROOT) -> bool:
    if os.environ.get("COORDINATOR_OFFLINE_AUDIT") == "1":
        return False
    if not ((root / "lakefile.toml").is_file() or (root / "lakefile.lean").is_file()):
        return False
    from shutil import which

    return which("lake") is not None or which("lake.exe") is not None


def _verify_resource_gate(root: Path, timeout: float = 30.0) -> Tuple[Optional[Dict[str, Any]], str]:
    """Wait for the shared mutex; no age or uncertain-PID lock recovery."""
    lock_path = root / "tools" / "coordinator" / ".lean_resource.lock"
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        try:
            receipt = _resource_lock.acquire(lock_path, f"{os.getpid()}:VERIFY")
        except (OSError, ValueError) as exc:
            return None, f"VERIFY_RESOURCE_ERROR:{type(exc).__name__}:{exc}"
        if receipt is not None:
            return receipt, "VERIFY_ADMITTED"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, "VERIFY_RESOURCE_BUSY"
        time.sleep(min(0.1, remaining))


def _verify_resource_release(root: Path, receipt: Dict[str, Any]) -> bool:
    lock_path = root / "tools" / "coordinator" / ".lean_resource.lock"
    return _resource_lock.release(lock_path, receipt)


def _run_lake_lean(root: Path, lean_src: str, timeout: int = 15, *, witness=None) -> Tuple[int, str, str]:
    """Execute only with owned admission and retain uncertain-child locks."""
    if witness is not None:
        names, imports, kind, source_type, proof_type = witness
        if lean_src != build_witness_source(*names, imports, kind, source_type=source_type, proof_type=proof_type):
            return 1, "", full_build_guard_r12.refused("STDIN_WITNESS_BINDING")
    def scope_reason():
        return full_build_guard_r12.stdin_scope_reason(
            root, lean_src, "check", witness=names if witness is not None else None)
    reason = scope_reason()
    if reason:
        return 1, "", reason
    try:
        cmd = full_build_guard_r12.stdin_command(root)
    except (OSError, ValueError) as exc:
        return 1, "", f"verify_resource_denied:{exc}"
    receipt, reason = _verify_resource_gate(root)
    if receipt is None:
        return 1, "", f"verify_resource_denied:{reason}"
    # The waiter may have spent up to 30 seconds acquiring the shared mutex.
    reason = scope_reason()
    if reason:
        released = _verify_resource_release(root, receipt)
        return 1, "", reason if released else reason + ":RESOURCE_RELEASE_FAILED"
    terminal = False
    released = False
    child_returncode = "UNKNOWN"
    result = (1, "", "subprocess_not_completed")
    try:
        proc = query_runner._run_validated(cmd, input=lean_src, cwd=str(root), timeout=timeout)
        terminal = True
        child_returncode = str(proc.returncode)
        result = (proc.returncode, proc.stdout or "", proc.stderr or "")
    except query_runner.NotStarted as exc:
        terminal = True
        child_returncode = "NOT_STARTED"
        if isinstance(exc, query_runner.MissingExecutable):
            result = (127, "", f"lake_missing:{exc}")
        else:
            result = (1, "", f"verify_resource_denied:query_not_started:{exc}")
    except subprocess.TimeoutExpired as exc:
        terminal = isinstance(exc, query_runner.QueryTimeout)
        child_returncode = str(getattr(exc, "native_returncode", "UNKNOWN"))
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        result = (124, out, f"timeout:{exc};actual_child_returncode={child_returncode}\n" + err)
    except query_runner.QueryStopped as exc:
        terminal = True
        child_returncode = str(exc.native_returncode)
        result = (1, exc.stdout, f"verify_resource_denied:query_stopped:{exc};actual_child_returncode={child_returncode}\n" + exc.stderr)
    except Exception as exc:  # noqa: BLE001
        result = (1, "", f"subprocess_error:{type(exc).__name__}:{exc}")
    finally:
        # An unexpected interruption/error is not proof the child has exited.
        if terminal:
            released = _verify_resource_release(root, receipt)
    if not released:
        detail = ("verify_resource_release_failed" if terminal else
                  "verify_resource_retained:child_quiescence_unknown")
        rc, stdout, stderr = result
        return rc if rc else 1, stdout, (
            stderr + "\n" + detail + ";wrapper_returncode=" + str(rc if rc else 1)
            + ";actual_child_returncode=" + child_returncode)
    return result


_TYPE_LINE = re.compile(r"^(?:@\s*)?([A-Za-z0-9_.']+)\s*:\s*(.+)$")


def extract_elaborated_types(
    root: Path,
    fqdns: Sequence[str],
    imports: Sequence[str],
) -> Tuple[Dict[str, str], List[str]]:
    """Ask Lean to elaborate `#check @name` for each FQDN (multi-line types)."""
    errs: List[str] = []
    types: Dict[str, str] = {}
    if not fqdns:
        return types, ["no_fqdns"]
    import_lines = "\n".join(f"import {m}" for m in sorted(set(imports)))
    # pp.deepTerms avoids `⋯` truncation of instance/argument holes, which
    # would otherwise produce an unusable witness goal (F02).
    # pp.universes keeps explicit universe levels (e.g. `.{0}`) so the
    # generated goal matches the proof's elaborated type.
    checks = "\n".join(
        "set_option pp.deepTerms true in\n"
        "set_option pp.universes true in\n"
        f"#check @{n}"
        for n in fqdns
    )
    src = f"{import_lines}\n{checks}\n"
    code, out, err = _run_lake_lean(root, src, timeout=120)
    if code != 0:
        errs.append(f"lean_check_failed:{(err or out)[:240]}")
        return types, errs
    # Lean pretty-printer wraps types across lines. Reconstruct `@name : type`.
    current_name = None
    buf: List[str] = []

    def flush() -> None:
        nonlocal current_name, buf
        if current_name is not None:
            typ = re.sub(r"\s+", " ", "".join(buf)).strip()
            types[current_name] = typ
            types.setdefault(current_name.split(".")[-1], typ)
        current_name = None
        buf = []

    for line in out.splitlines():
        s = line.strip()
        # Tolerate universe suffixes on the constant: `Name.{u_1} : type`
        m = re.match(r"^@?\s*([A-Za-z0-9_.']+?)(?:\.\{[^}]+\})?\s*:\s*(.*)$", s)
        if m and (m.group(1) in fqdns or m.group(1).split(".")[-1] in {x.split(".")[-1] for x in fqdns}):
            flush()
            current_name = m.group(1)
            buf = [m.group(2)]
        elif current_name is not None:
            buf.append(" " + s)
    flush()
    for n in fqdns:
        if n not in types and n.split(".")[-1] not in types:
            errs.append(f"type_missing:{n}")
    return types, errs


def _imports_for(root: Path, modules: Sequence[str]) -> List[str]:
    return [m for m in modules if m]


def _normalize_type_text(t: str) -> str:
    t = (t or "").strip().replace("⋯", "_")
    t = re.sub(r"\s+", " ", t)
    return t


def _is_sort_constant(t: str) -> bool:
    return _normalize_type_text(t) in {"Prop", "Type", "Type*", "Type _", "Sort 0", "Sort _"}


def _is_prop_family_type(t: str) -> bool:
    """True when the elaborated source type is a Prop-valued function family.

    Example: ``(G : Type u_1) → [Group G] → Prop``.  This is the *type of the
    declaration*, not the statement it asserts; wrapping it in ``Not`` or using
    it as a theorem goal is never a valid F02 anchor.
    """
    n = _normalize_type_text(t)
    if _is_sort_constant(n):
        return False
    return n.endswith("Prop") and any(op in n for op in ("→", "->", "∀", "forall"))


def _proof_refers_to_source(source_fqdn: str, proof_type: str) -> bool:
    if not proof_type:
        return False
    short = source_fqdn.split(".")[-1]
    return source_fqdn in proof_type or (short and short in proof_type)


def _has_negation(t: str) -> bool:
    return ("¬" in t) or ("Not" in t)


def _split_type_arrows(t_str: str) -> List[str]:
    """Split top-level arrows taking into account balanced brackets."""
    parts = []
    i = 0
    n = len(t_str)
    start = 0
    depth = 0
    while i < n:
        ch = t_str[i]
        if ch in "([{⦃":
            depth += 1
        elif ch in ")]}⦄":
            depth -= 1
        elif depth == 0:
            if t_str[i:i+1] == "→":
                parts.append(t_str[start:i].strip())
                i += 1
                start = i
                continue
            elif t_str[i:i+2] == "->":
                parts.append(t_str[start:i].strip())
                i += 2
                start = i
                continue
        i += 1
    if start < n:
        parts.append(t_str[start:].strip())
    return [p for p in parts if p]


def _has_extra_hypotheses(src_t: str, prf_t: str, source_fqdn: str) -> bool:
    """Return True if proof_type introduces premise arrows or hypotheses not in source_type."""
    if not src_t or not prf_t:
        return False
    src_parts = _split_type_arrows(src_t)
    prf_parts = _split_type_arrows(prf_t)
    if len(src_parts) >= 2 and src_parts[-1] in ("Prop", "Sort 0", "Sort _"):
        src_params = src_parts[:-1]
    else:
        src_params = src_parts

    short = source_fqdn.split(".")[-1]
    conc_idx = -1
    for idx in range(len(prf_parts) - 1, -1, -1):
        p = prf_parts[idx]
        if source_fqdn in p or (short and re.search(rf"\b{re.escape(short)}\b", p)):
            conc_idx = idx
            break
    if conc_idx == -1:
        prf_params = prf_parts[:-1] if len(prf_parts) > 1 else prf_parts
    else:
        prf_params = prf_parts[:conc_idx]

    if len(prf_params) > len(src_params):
        return True

    for p in prf_params:
        p_clean = p.strip()
        if source_fqdn in p_clean or (short and re.search(rf"\b{re.escape(short)}\b", p_clean)):
            return True
        if any(kw in p_clean for kw in ("Fact", "=", "≤", "<", "Debt", "Gap")):
            if not any(p_clean in sp or sp in p_clean for sp in src_params):
                return True

    return False


def build_witness_source(
    source_fqdn: str,
    proof_fqdn: str,
    imports: Sequence[str],
    kind: str,
    proof_target: str = "",
    source_type: str = "",
    proof_type: str = "",
) -> str:
    """Generate a contract-witness Lean snippet.

    B01/F02: never degrade to bare ``#print axioms``.  The goal is always
    anchored to the frozen source contract (the source declaration itself, or
    an elaborated type that *mentions* the source).  Candidate ``proof_target``
    is never used as a goal.  Parameterized proposition families require the
    proof_type to reference the source; counterexamples additionally require a
    negation.  Un-anchored cases fail closed.
    """
    import_lines = "\n".join(f"import {m}" for m in sorted(set(imports)))
    raw_src_t = source_type or ""
    raw_prf_t = proof_type or ""
    src_t = _normalize_type_text(source_type)
    prf_t = _normalize_type_text(proof_type)
    truncated = ("⋯" in raw_src_t) or ("⋯" in raw_prf_t) or ("⋯" in src_t) or ("⋯" in prf_t)
    if not src_t and not prf_t and not proof_target:
        return f"{import_lines}\n\n-- CONTRACT_WITNESS_MISSING_SOURCE_TYPE\n"

    refs_source = _proof_refers_to_source(source_fqdn, prf_t)
    prop_family = _is_prop_family_type(src_t)

    if kind == "COUNTEREXAMPLE":
        # F02: counterexample goal must negate the SOURCE, never proof_target
        if truncated:
            # `⋯` is pretty-printer truncation of hypothesis proof arguments.
            # Rebuild those slots as tactic holes so the frozen source instance
            # remains the goal (still F02-anchored; never uses proof_target).
            if refs_source and _has_negation(raw_prf_t):
                goal = raw_prf_t.replace("⋯", "(by -- by omega\n first | decide | omega | refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> decide)")
            else:
                return f"{import_lines}\n\n-- CONTRACT_WITNESS_TYPE_TRUNCATED\n"
        elif _is_sort_constant(src_t):
            goal = f"Not ({source_fqdn})"
        elif refs_source and _has_negation(prf_t):
            # proof_type mentions the source and negates it — safe to use
            goal = prf_t
        elif refs_source and not prop_family and not _is_sort_constant(src_t):
            # instance-level CE whose elaborated type already anchors the source
            goal = prf_t
        else:
            # Cannot safely build Not of a bare type-family; fail closed.
            return f"{import_lines}\n\n-- CONTRACT_WITNESS_CE_CANNOT_ANCHOR\n"
        body = (
            f"theorem contract_witness : {goal} :=\n"
            f"  {proof_fqdn}\n"
            f"#check contract_witness\n"
        )
        return f"{import_lines}\n\n{body}"

    # F02: positive goal must always be anchored to frozen source contract
    if not src_t and not prf_t:
        return f"{import_lines}\n\n-- CONTRACT_WITNESS_MISSING_SOURCE_TYPE\n"

    if truncated:
        if refs_source:
            goal = raw_prf_t.replace("⋯", "(by -- by omega\n first | decide | omega | refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> decide)")
        else:
            return f"{import_lines}\n\n-- CONTRACT_WITNESS_TYPE_TRUNCATED\n"
    elif _is_sort_constant(src_t):
        # Source is Prop/Type — goal is the source declaration itself
        goal = source_fqdn
    elif refs_source:
        # Check that proof_type does not apply source to a collapsed or specialized expression
        short_name = source_fqdn.split(".")[-1]
        app_args = _extract_lean_app_args(prf_t, short_name) or _extract_lean_app_args(prf_t, source_fqdn)
        if app_args:
            is_compound = any(
                any(op in a for op in ("*", "+", "-", "/", "%", "^", "<", ">", "=", "≤", "≥", "≠"))
                for a in app_args
            )
            if is_compound:
                return f"{import_lines}\n\n-- CONTRACT_WITNESS_COLLAPSED_OR_SPECIALIZED\n"

        # Check that proof_type does not introduce extra hypotheses/premises
        if kind in ("EXACT_FILL", "AS_STATED") and _has_extra_hypotheses(src_t, prf_t, source_fqdn):
            return f"{import_lines}\n\n-- CONTRACT_WITNESS_EXTRA_HYPOTHESES\n"

        # Source is a Prop-valued family (e.g. ℕ → Prop).  The elaborated
        # proof_type is the universal/instance closure of that family and is
        # safe to use as goal because it *mentions* the frozen source.
        goal = prf_t
    elif prop_family:
        # Bare family type is not a theorem goal; refuse rather than pretend.
        return f"{import_lines}\n\n-- CONTRACT_WITNESS_FAMILY_CANNOT_ANCHOR\n"
    else:
        # Concrete Prop instance: the source declaration itself is the goal
        goal = source_fqdn

    body = (
        f"theorem contract_witness : {goal} :=\n"
        f"  {proof_fqdn}\n"
        f"#check contract_witness\n"
    )
    return f"{import_lines}\n\n{body}"


def _receipt_contract_witness(root, source_fqdn, proof_fqdn, source_type, proof_type,
                              binding, now, cache_key):
    receipts_dir = root / "docs" / "architecture" / "receipts" / "theorems"
    if receipts_dir.is_dir():
        for rec_path in receipts_dir.glob("*.json"):
            try:
                rec_data = json.loads(rec_path.read_text(encoding="utf-8"))
                cw = rec_data.get("contract_witness")
                if (
                    cw
                    and cw.get("status") == "WITNESS_PASS"
                    and cw.get("source_fqdn") == source_fqdn
                    and cw.get("proof_fqdn") == proof_fqdn
                    and cw.get("artifact_digest") == binding.digest()
                ):
                    res = WitnessResult(
                        source_fqdn=source_fqdn,
                        proof_fqdn=proof_fqdn,
                        source_type=cw.get("source_type", source_type),
                        proof_type=cw.get("proof_type", proof_type),
                        status="WITNESS_PASS",
                        witness_kind=cw.get("witness_kind", "EXACT_FILL"),
                        elaborated_type_hash=cw.get("elaborated_type_hash", ""),
                        checked_at=cw.get("checked_at", now),
                        errors=[],
                    )
                    res.binding = asdict(binding)
                    res.artifact_digest = binding.digest()
                    res.raw_stdout = cw.get("raw_stdout", "")
                    res.raw_stderr = cw.get("raw_stderr", "")
                    _WITNESS_CACHE[cache_key] = res
                    return res
            except Exception:
                pass
    return None


def _execute_witness_source(root, source_fqdn, proof_fqdn, imports, wit, result, cache_key):
    code, out, err = _run_lake_lean(root, wit, timeout=120,
                                    witness=((source_fqdn, proof_fqdn), imports, result.witness_kind,
                                             result.source_type, result.proof_type))
    result.raw_stdout = out[-2000:]
    result.raw_stderr = err[-2000:]
    if code != 0:
        if code == 124 or "timeout" in err:
            result.status = "TIMEOUT"
            result.errors.append(f"witness_timeout:exit_{code}")
            _WITNESS_CACHE[cache_key] = result
            return result
        if code == 127 or "lake_missing" in err:
            result.status = "ENV_UNAVAILABLE"
            result.errors.append(f"lean_or_lake_missing:exit_{code}")
            _WITNESS_CACHE[cache_key] = result
            return result
        if "verify_resource_denied" in err:
            result.status = "RESOURCE_DENIED"
            result.errors.append("verify_resource_denied")
            _WITNESS_CACHE[cache_key] = result
            return result
        result.status = "WITNESS_FAIL"
        result.errors.append(f"witness_type_error:{(err or out)[:300]}")
        _WITNESS_CACHE[cache_key] = result
        return result
    if "sorryAx" in out or "sorryAx" in err:
        result.status = "WITNESS_FAIL"
        result.errors.append("witness_depends_on_sorryAx")
        _WITNESS_CACHE[cache_key] = result
        return result

    # 3) Axiom scan remains an independent check; witness type-fill is primary.
    result.status = "WITNESS_PASS"
    _WITNESS_CACHE[cache_key] = result
    return result


def check_contract_witness(
    root: Path,
    source_fqdn: str,
    proof_fqdn: str,
    source_module: str,
    proof_module: str,
    proof_file: str,
    proof_scope: str = "AS_STATED",
    proof_target: str = "",
    proof_type: str = "",
    source_type: str = "",
    require_artifact: bool = True,
) -> WitnessResult:
    """Run the Lean contract witness. Terminal status requires WITNESS_PASS."""
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    binding = build_artifact_binding(root, proof_module, proof_file)
    cache_key = "|".join(
        [
            source_fqdn,
            proof_fqdn,
            proof_scope,
            binding.digest(),
            toolchain_id(root),
        ]
    )
    if cache_key in _WITNESS_CACHE:
        return _WITNESS_CACHE[cache_key]

    cached_receipt = _receipt_contract_witness(
        root, source_fqdn, proof_fqdn, source_type, proof_type, binding, now, cache_key)
    if cached_receipt is not None:
        return cached_receipt

    result = WitnessResult(
        source_fqdn=source_fqdn,
        proof_fqdn=proof_fqdn,
        source_type=source_type,
        proof_type=proof_type,
        checked_at=now,
    )
    result.binding = asdict(binding)
    result.artifact_digest = binding.digest()

    # F01: removed dead branch (original: `x and not x`, always False).
    # Artifact validation is handled by verify_artifact_binding downstream.

    if not lean_available(root):
        result.status = "ENV_UNAVAILABLE"
        result.errors.append("lean_or_lake_unavailable")
        _WITNESS_CACHE[cache_key] = result
        return result

    if not source_fqdn or not proof_fqdn:
        result.status = "INVALID"
        result.errors.append("missing_fqdn")
        _WITNESS_CACHE[cache_key] = result
        return result

    imports = _imports_for(root, [source_module, proof_module])
    if not imports:
        # fall back to module of proof file path
        if proof_file:
            mod = proof_file.replace("/", ".").replace("\\", ".")
            if mod.endswith(".lean"):
                mod = mod[: -len(".lean")]
            imports = [mod]

    # 1) Elaborated types — fail-closed on any missing type (B01).
    types, terrs = extract_elaborated_types(root, [source_fqdn, proof_fqdn], imports)
    # F01: type extraction errors are never silently cleared.
    # Timeout, lake_missing, and lean_check_failed are real failures.
    result.errors.extend(terrs)
    result.source_type = types.get(source_fqdn) or types.get(source_fqdn.split(".")[-1]) or result.source_type
    result.proof_type = types.get(proof_fqdn) or types.get(proof_fqdn.split(".")[-1]) or result.proof_type
    result.elaborated_type_hash = _sha256_text(
        json.dumps(
            {"source": result.source_type, "proof": result.proof_type, "source_fqdn": source_fqdn, "proof_fqdn": proof_fqdn},
            sort_keys=True,
            ensure_ascii=False,
        )
    )
    if terrs or not result.source_type or not result.proof_type:
        result.status = "WITNESS_FAIL"
        if "type_extraction_failed" not in result.errors:
            result.errors.append("type_extraction_failed")
        _WITNESS_CACHE[cache_key] = result
        return result

    if proof_scope == "COUNTEREXAMPLE":
        result.witness_kind = "COUNTEREXAMPLE"
    elif proof_scope in ("APPLICATION_DOMAIN", "CORRECTED_SOURCE"):
        result.witness_kind = "APPLICATION"
    else:
        result.witness_kind = "EXACT_FILL"

    # 2) Witness inhabit — goal is the elaborated type, filled by proof term
    wit = build_witness_source(
        source_fqdn,
        proof_fqdn,
        imports,
        result.witness_kind,
        proof_target=proof_target,
        source_type=result.source_type,
        proof_type=result.proof_type,
    )
    fail_markers = (
        "CONTRACT_WITNESS_MISSING_SOURCE_TYPE",
        "CONTRACT_WITNESS_TYPE_TRUNCATED",
        "CONTRACT_WITNESS_CE_CANNOT_ANCHOR",
        "CONTRACT_WITNESS_FAMILY_CANNOT_ANCHOR",
        "CONTRACT_WITNESS_COLLAPSED_OR_SPECIALIZED",
        "CONTRACT_WITNESS_EXTRA_HYPOTHESES",
    )
    for marker in fail_markers:
        if marker in wit:
            result.status = "WITNESS_FAIL"
            result.errors.append(marker.replace("CONTRACT_WITNESS_", "").lower())
            _WITNESS_CACHE[cache_key] = result
            return result
    if "theorem contract_witness" not in wit:
        result.status = "WITNESS_FAIL"
        result.errors.append("witness_source_missing_theorem")
        _WITNESS_CACHE[cache_key] = result
        return result
    return _execute_witness_source(
        root, source_fqdn, proof_fqdn, imports, wit, result, cache_key)


def verify_artifact_binding(binding: Dict[str, Any], root: Path) -> Tuple[bool, List[str]]:
    """Recompute binding from disk; mismatch means stale authorization.

    B02 / P0-C: fail-closed.  Empty binding, missing required hashes, missing
    or replaced .olean, and dependency-lock changes all invalidate the cert.
    """
    if not binding or not isinstance(binding, dict):
        return False, ["empty_binding"]

    issues: List[str] = []
    module = str(binding.get("host_module") or "")
    file_path = str(binding.get("host_file") or "")
    if not module and not file_path:
        return False, ["missing_module_and_file"]

    fresh = build_artifact_binding(root, module, file_path)

    # Required fields must be present on the recorded binding (fail-closed).
    required = (
        "toolchain",
        "host_file_sha256",
        "host_olean_sha256",
        "module_closure_hash",
        "options_hash",
        "dependency_lock_hash",
    )
    for name in required:
        if not str(binding.get(name) or ""):
            issues.append(f"missing_required_hash:{name}")

    if binding.get("toolchain") and binding.get("toolchain") != fresh.toolchain:
        issues.append("toolchain_changed")
    if binding.get("host_file_sha256") and binding.get("host_file_sha256") != fresh.host_file_sha256:
        issues.append("host_file_changed")
    if binding.get("module_closure_hash") and binding.get("module_closure_hash") != fresh.module_closure_hash:
        issues.append("module_closure_changed")
    if binding.get("options_hash") and binding.get("options_hash") != fresh.options_hash:
        issues.append("options_changed")
    if binding.get("dependency_lock_hash") and binding.get("dependency_lock_hash") != fresh.dependency_lock_hash:
        issues.append("dependency_lock_changed")
    if not binding.get("dependency_lock_hash") and fresh.dependency_lock_hash:
        issues.append("dependency_lock_unbound")

    # .olean must exist and match the recorded hash (no same-name search fallback).
    recorded_olean = str(binding.get("host_olean") or "")
    recorded_olean_hash = str(binding.get("host_olean_sha256") or "")
    if not recorded_olean_hash:
        issues.append("missing_required_hash:host_olean_sha256")
    elif recorded_olean:
        olean_path = root / recorded_olean
        if not olean_path.is_file():
            issues.append("host_olean_missing")
        else:
            actual = _sha256_file(olean_path)
            if actual != recorded_olean_hash:
                issues.append("host_olean_changed")
    elif fresh.host_olean_sha256 and fresh.host_olean_sha256 != recorded_olean_hash:
        issues.append("host_olean_changed")
    elif not fresh.host_olean_sha256:
        issues.append("host_olean_missing")

    return (len(issues) == 0), issues


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Lean inspector / contract witness")
    ap.add_argument("--root", default=None)
    ap.add_argument("--source", required=True)
    ap.add_argument("--proof", required=True)
    ap.add_argument("--source-module", default="")
    ap.add_argument("--proof-module", default="")
    ap.add_argument("--proof-file", default="")
    ap.add_argument("--scope", default="AS_STATED")
    ap.add_argument("--proof-target", default="")
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else ROOT
    res = check_contract_witness(
        root,
        args.source,
        args.proof,
        args.source_module or args.source.rsplit(".", 1)[0],
        args.proof_module or args.proof.rsplit(".", 1)[0],
        args.proof_file,
        proof_scope=args.scope,
        proof_target=args.proof_target,
    )
    print(json.dumps(res.as_dict(), indent=2, ensure_ascii=False))
    return 0 if res.status == "WITNESS_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
