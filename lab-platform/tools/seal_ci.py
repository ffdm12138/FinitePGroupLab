#!/usr/bin/env python3
"""Portable seal CI for the V5 architecture final seal.

Read-only with respect to the repository tree.  Orchestrates three
independent verification stages and writes one evidence JSON:

  stage A  -- clean worktree of the implementation commit: verify the
              portable decoupling evidence manifest byte-for-byte.
  stage B  -- live root, serialized: unit suite, synthetic-release suite,
              live suite (module test_launch_gate).  Records failed /
              error / skipped test IDs with their failure class.
  stage C  -- (tag only) clean worktree of the seal tag: independent
              post-seal certificate verification, legacy-code hygiene
              gate, and the allowed two-commit diff whitelist.

Any stage failure exits non-zero and marks the evidence FAIL.  The
script never creates a certificate, a PASS report, or a tag.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

_COORDINATOR_DIR = Path(__file__).resolve().parent / "coordinator"
if str(_COORDINATOR_DIR) not in sys.path:
    sys.path.insert(0, str(_COORDINATOR_DIR))
from readiness import FROZEN_V5_EVIDENCE_REL, FROZEN_V5_EVIDENCE_MANIFEST_SHA256

EVIDENCE_SCHEMA = "V5_SEAL_CI_EVIDENCE_V1"
EVIDENCE_DIRNAME = Path("docs/architecture/V5_DECOUPLING_EVIDENCE")

ALLOWED_SEAL_DIFF = (
    "docs/architecture/",
    "tools/seal_ci.py",
    "tools/check_legacy_code_hygiene.py",
    "tools/coordinator/core.py",
    "tools/coordinator/projections.py",
    "tools/coordinator/seal_bundle.py",
    ".gitattributes",
)

LIVE_SUITES = (
    ("unit", "tools/coordinator/test_unit_v5.py"),
    ("synthetic", "tools/coordinator/test_synthetic_release_v5.py"),
    ("live", "tools/coordinator/test_live_state_v5.py"),
)

TEST_LINE = re.compile(r"^(?P<test>\S+) \(.+?\) \.\.\. (?P<kind>ok|FAIL|ERROR|skipped.*)$")


def run(cmd: list[str], cwd: Path) -> tuple[int, str]:
    proc = subprocess.run(
        cmd, cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def git(root: Path, *args: str) -> tuple[int, str]:
    return run(["git", *args], root)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def add_worktree(root: Path, commit: str) -> Path:
    path = Path(tempfile.mkdtemp(prefix="v5-seal-wt-"))
    code, out = git(root, "worktree", "add", "--detach", str(path), commit)
    if code != 0:
        raise RuntimeError("worktree add failed: " + out[-800:])
    return path


def drop_worktree(root: Path, path: Path) -> None:
    git(root, "worktree", "remove", "--force", str(path))
    git(root, "worktree", "prune")


# ---------------------------------------------------------------- stage A


def stage_a(root: Path, impl_commit: str) -> dict:
    """Verify the portable evidence AS COMMITTED in the implementation tree.

    Uses canonical blob bytes (git cat-file), not checkout bytes: pre-seal
    trees predate the ``*.json text eol=lf`` pin, so a raw checkout would
    apply CRLF smudging that the recorded SHA256 bindings never covered.
    Blob bytes are exactly what any clean worktree with the pin checks out,
    and are the portable, deterministic form of the evidence.
    """
    result: dict = {"stage": "A", "impl_commit": impl_commit, "mode": "blob_canonical_bytes"}
    current_exists, _ = git(root, "cat-file", "-t",
                            impl_commit + ":" + EVIDENCE_DIRNAME.as_posix())
    frozen = current_exists != 0
    base = (FROZEN_V5_EVIDENCE_REL if frozen else EVIDENCE_DIRNAME).as_posix() + "/"
    result["evidence_location"] = base.rstrip("/")
    outer_raw = _git_blob(root, impl_commit, base + "manifest.sha256")
    if outer_raw is None:
        result["verdict"] = "FAIL"
        result["reason"] = "PORTABLE_MANIFEST_MISSING"
        return result
    bad: list[str] = []
    outer = 0
    root_digest = ""
    for line in outer_raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, _, rel = line.partition("  ")
        rel = rel.strip().replace("\\", "/")
        if not digest or not rel or "/" in rel or ".." in rel:
            bad.append("MALFORMED:" + line)
            continue
        root_digest = digest.strip().lower()
        outer += 1
    inner_raw = _git_blob(root, impl_commit, base + "EVIDENCE_MANIFEST.json")
    inner = 0
    declared_root = ""
    if inner_raw is None:
        bad.append("MISSING:EVIDENCE_MANIFEST.json")
    else:
        if frozen and hashlib.sha256(inner_raw).hexdigest() != FROZEN_V5_EVIDENCE_MANIFEST_SHA256:
            bad.append("FROZEN_MANIFEST_BINDING")
        try:
            data = json.loads(inner_raw.decode("utf-8"))
            declared_root = str(data.get("root_sha256") or "")
            files = data.get("files") if isinstance(data.get("files"), list) else []
            for item in files:
                rel = str(item.get("path") or "").replace("\\", "/")
                if not rel or "/" in rel or ".." in rel:
                    bad.append("INNER_MALFORMED:" + rel)
                    continue
                raw = _git_blob(root, impl_commit, base + rel)
                if raw is None:
                    bad.append("MISSING:" + rel)
                elif hashlib.sha256(raw).hexdigest() != str(item.get("sha256") or ""):
                    bad.append("HASH:" + rel)
                elif len(raw) != int(item.get("size", -1)):
                    bad.append("SIZE:" + rel)
                else:
                    inner += 1
            declared = data.get("file_count")
            if isinstance(declared, int) and declared != inner:
                bad.append(f"INNER_COUNT:{declared}!={inner}")
            unsigned = {
                "schema_version": data.get("schema_version"),
                "file_count": data.get("file_count"),
                "files": files,
                "root_sha256": "",
            }
            material = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            recomputed = hashlib.sha256(
                ("V5_DECOUPLING_EVIDENCE_V1|" + material).encode("utf-8")
            ).hexdigest()
            if recomputed != declared_root:
                bad.append("ROOT_DIGEST_MISMATCH")
        except (ValueError, UnicodeDecodeError) as exc:
            bad.append("INNER_INVALID:" + repr(exc))
    if root_digest and root_digest != declared_root:
        bad.append("DETACHED_ROOT_MISMATCH")
    result["outer_entries_verified"] = outer
    result["inner_entries_verified"] = inner
    if bad:
        result["verdict"] = "FAIL"
        result["failures"] = bad
    else:
        result["verdict"] = "PASS"
    return result


def _git_blob(root: Path, commit: str, path: str) -> bytes | None:
    proc = subprocess.run(
        ["git", "cat-file", "blob", f"{commit}:{path}"],
        cwd=str(root), capture_output=True, timeout=120,
    )
    return proc.stdout if proc.returncode == 0 else None


# ---------------------------------------------------------------- stage B


def parse_unittest(output: str) -> dict:
    tests: dict[str, str] = {}
    for line in output.splitlines():
        m = TEST_LINE.match(line.strip())
        if m:
            tests[m.group("test")] = m.group("kind")
    ran = re.search(r"^Ran (\d+) tests? in ([\d.]+)s", output, re.M)
    failed = re.search(r"^FAILED \((.*)\)", output, re.M)
    ok = re.search(r"^OK(?: \(skipped=\d+\))?$", output, re.M)
    return {
        "ran": int(ran.group(1)) if ran else None,
        "verdict": "FAIL" if failed else ("PASS" if ok else "UNKNOWN"),
        "summary": failed.group(1) if failed else (ok.group(0) if ok else ""),
        "failed": sorted(t for t, k in tests.items() if k == "FAIL"),
        "errors": sorted(t for t, k in tests.items() if k == "ERROR"),
        "skipped": sorted(t for t, k in tests.items() if k.startswith("skipped")),
    }


def stage_b(root: Path) -> dict:
    result: dict = {"stage": "B", "root": str(root), "suites": {}}
    overall = "PASS"
    for name, script in LIVE_SUITES:
        code, out = run([sys.executable, script], root)
        parsed = parse_unittest(out)
        parsed["exit_code"] = code
        if code != 0 or parsed["verdict"] != "PASS":
            overall = "FAIL"
            parsed["output_tail"] = out[-2000:]
        result["suites"][name] = parsed
    result["verdict"] = overall
    return result


# ---------------------------------------------------------------- stage C


def stage_c(root: Path, impl_commit: str, seal_commit: str, tag: str) -> dict:
    result: dict = {"stage": "C", "tag": tag, "checks": {}}
    code, out = git(root, "rev-parse", tag + "^{commit}")
    if code != 0:
        result["verdict"] = "FAIL"
        result["reason"] = "TAG_MISSING"
        return result
    resolved = out.strip().splitlines()[0]
    if seal_commit and resolved != seal_commit:
        result["verdict"] = "FAIL"
        result["reason"] = "TAG_NOT_ON_SEAL_COMMIT:" + resolved
        return result
    worktree = add_worktree(root, tag)
    try:
        # 1a. in-worktree certificate verification.  The path-derived root
        # identity cannot match inside a clean worktree by construction
        # (canonical_repo_identity_v1 normalizes the root path itself), so
        # exactly that one failure is tolerated here; every other binding
        # (bundle hashes, seal id, readiness binding, implementation commit
        # and tree) must still hold.
        code, out = run(
            [sys.executable, "tools/verify_architecture_seal.py", "--root", "."], worktree
        )
        wt_failures = sorted(
            line.split("=", 1)[1]
            for line in out.splitlines()
            if line.startswith("SEAL_VERIFICATION_FAILURE=")
        )
        identity_only = wt_failures == ["CERT_ROOT_IDENTITY_DRIFT"]
        if code == 0:
            wt_verdict = "PASS"
        elif identity_only and not wt_failures == []:
            wt_verdict = "PASS_IDENTITY_EXEMPTED"
        else:
            wt_verdict = "FAIL"
        result["checks"]["seal_certificate_worktree"] = {
            "exit_code": code,
            "verdict": wt_verdict,
            "failures": wt_failures,
            "output_tail": out[-800:] if code else "",
        }
        # 1b. live-root verification: the certificate's own checkout must
        # pass the full verifier including the identity binding, and must be
        # at the seal commit.
        head_code, head_out = git(root, "rev-parse", "HEAD")
        result["checks"]["live_root_head_is_seal_commit"] = {
            "exit_code": head_code,
            "verdict": "PASS" if head_code == 0 and head_out.strip() == seal_commit else "FAIL",
            "head": head_out.strip()[:12],
        }
        code, out = run(
            [sys.executable, "tools/verify_architecture_seal.py", "--root", "."], root
        )
        result["checks"]["seal_certificate_live_root"] = {
            "exit_code": code, "verdict": "PASS" if code == 0 else "FAIL",
            "output_tail": out[-800:] if code else "",
        }
        # 2. legacy-code hygiene gate
        code, out = run(
            [sys.executable, "tools/check_legacy_code_hygiene.py", "--root", "."], worktree
        )
        result["checks"]["legacy_code_hygiene"] = {
            "exit_code": code, "verdict": "PASS" if code == 0 else "FAIL",
            "output_tail": out[-800:] if code else "",
        }
        # 3. two-commit diff whitelist
        code, out = git(root, "diff", "--name-only", impl_commit, seal_commit)
        paths = [p.strip() for p in out.splitlines() if p.strip()]
        if code != 0:
            result["checks"]["diff_whitelist"] = {"verdict": "FAIL", "reason": "GIT_DIFF_FAILED"}
        else:
            bad = [
                p for p in paths
                if not any(p == a or (a.endswith("/") and p.startswith(a)) for a in ALLOWED_SEAL_DIFF)
            ]
            result["checks"]["diff_whitelist"] = {
                "verdict": "PASS" if not bad else "FAIL",
                "diff_count": len(paths),
                "disallowed": bad,
            }
        result["verdict"] = (
            "PASS"
            if all(
                str(c.get("verdict") or "").startswith("PASS")
                for c in result["checks"].values()
            )
            else "FAIL"
        )
    finally:
        drop_worktree(root, worktree)
    return result


# -------------------------------------------------------------------- main


def main() -> int:
    parser = argparse.ArgumentParser(description="portable V5 seal CI (read-only)")
    parser.add_argument("--root", default=".")
    parser.add_argument("--stages", default="A,B")
    parser.add_argument("--impl-commit", default="")
    parser.add_argument("--seal-commit", default="")
    parser.add_argument("--tag", default="")
    parser.add_argument("--evidence", default="")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    stages = {s.strip().upper() for s in args.stages.split(",") if s.strip()}
    impl_commit = args.impl_commit
    if not impl_commit:
        code, out = git(root, "log", "--format=%H", "-1", "--match=architecture: cut over v5 runtime")
        impl_commit = out.strip().splitlines()[0] if code == 0 and out.strip() else ""
    seal_commit = args.seal_commit
    if not seal_commit:
        code, out = git(root, "log", "--format=%H", "-1", "--match=architecture: seal v5 architecture")
        seal_commit = out.strip().splitlines()[0] if code == 0 and out.strip() else ""

    report: dict = {
        "schema_version": EVIDENCE_SCHEMA,
        "root": str(root),
        "python": sys.executable,
        "impl_commit": impl_commit,
        "seal_commit": seal_commit,
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stages": {},
    }
    overall = "PASS"
    try:
        if "A" in stages:
            if not impl_commit:
                raise RuntimeError("stage A requires --impl-commit")
            st = stage_a(root, impl_commit)
            report["stages"]["A"] = st
            overall = "FAIL" if st["verdict"] != "PASS" else overall
        if "B" in stages:
            st = stage_b(root)
            report["stages"]["B"] = st
            overall = "FAIL" if st["verdict"] != "PASS" else overall
        if "C" in stages:
            if not args.tag or not seal_commit:
                raise RuntimeError("stage C requires --tag and the seal commit")
            st = stage_c(root, impl_commit, seal_commit, args.tag)
            report["stages"]["C"] = st
            overall = "FAIL" if st["verdict"] != "PASS" else overall
    except Exception as exc:  # fail-closed
        report["stages"]["FATAL"] = {"verdict": "FAIL", "error": repr(exc)}
        overall = "FAIL"
    report["result"] = overall
    report["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    payload = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.evidence:
        path = Path(args.evidence)
        if not path.is_absolute():
            path = root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")
    print("V5_SEAL_CI=" + overall)
    for name, st in report["stages"].items():
        print(f"SEAL_CI_STAGE_{name}={st.get('verdict', 'N/A')}")
    if overall != "PASS":
        print(payload[-3000:])
    return 0 if overall == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
