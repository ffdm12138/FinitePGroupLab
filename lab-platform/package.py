#!/usr/bin/env python3
"""
FinitePGroups 审计快照生成器 v3

打包规范：
1. 目标产物规范：
   - 默认文件名简短并携带时间后缀：`FinitePGroups_YYYYMMDD_HHMMSS.zip`（精确至秒，如 `FinitePGroups_20261002_213800.zip`）。
   - 支持自定义 `--out <路径>` 或 `--prefix <前缀>`。
2. 历史包自动清理规范：
   - 打包成功且全量双重校验通过原子发布后，自动扫描并清理输出目录（项目根目录）下的所有旧版本 zip 包（包括历史遗留的 `FinitePGroups-audit.zip` 及旧时间戳包）。
   - 保持 fail-closed 语义：构建或校验失败时绝不触碰已有包；提供 `--keep-old` 选项可显式保留历史包。

架构（严格单向流水线，禁止回读活动 ROOT）：

    ACTIVE ROOT
      -> DISCOVERY            （带目录级剪枝的枚举）
      -> STAGING FREEZE       （全部复制到临时冻结区，带重试与稳定性校验）
      -> 所有 SHA256 / MANIFEST / self-check 只针对 STAGE
      -> SQLite snapshot      （只允许 sqlite3 backup API + quick_check）
      -> audit_meta 生成
      -> MANIFEST（路径唯一性强制检查）
      -> 两遍 ZIP：先构建并全量复验，再以真实复验结果重建并二次复验
      -> 复验通过后才 os.replace 原子发布
      -> 自动清理输出目录下的历史旧 zip 包

失败语义（fail-closed）：
  任何承重状态无法可靠捕获时立即失败；失败时删除临时 ZIP，
  绝不触碰既有已认证输出包。

用法：
    python package.py               # strict / 正式审计模式（默认，生成带时间后缀包并清理旧包）
    python package.py --strict      # 显式 strict
    python package.py --diagnostic  # 诊断模式（即使 TREE_RED 也留存快照，永不 CERTIFIED）
    python package.py --prefix FPG  # 指定文件名前缀（如 FPG_YYYYMMDD_HHMMSS.zip）
    python package.py --out my.zip  # 指定输出路径
    python package.py --keep-old    # 不自动删除旧 zip 包
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

SCHEMA_VERSION = 6

DEFAULT_PREFIX = "FinitePGroups"
LEGACY_OUT_NAME = "FinitePGroups-audit.zip"


def default_package_name(prefix: str = DEFAULT_PREFIX) -> str:
    """生成简短且带时间后缀的 zip 文件名：{prefix}_{YYYYMMDD_HHMMSS}.zip"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{timestamp}.zip"


# 历史常量兼容
OUT_NAME = LEGACY_OUT_NAME
TMP_NAME = LEGACY_OUT_NAME + ".tmp"

# 稳定锚点：这些目录在任何布局下都不属于审计真相，直接在 walk 层整树剪掉。
HARD_EXCLUDE_DIRS = {
    ".lake",
    ".git",
    ".coord",
    "__pycache__",
    ".idea",
    ".vscode",
    ".cursor",
    "node_modules",
    ".workbuddy",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tmp.driveupload",
}

# Reviewed source/governance roots. Other material can enter only through an
# exact local evidence reference; discovery never scans sibling projects.
SOURCE_PREFIXES = {
    "FinitePGroups", "article", "docs", "config", "tools", "campaign",
    "human_check", "Research", "audit", "md", "state", ".github",
    ".mimocode/plugin",
}
ROOT_INCLUDE_NAMES = {
    "AGENTS.md", "CLAUDE.md", "README.md", ".gitignore", ".gitattributes",
    ".cursorignore", "FinitePGroups.lean", "SmokeTest.lean", "lakefile.lean",
    "lakefile.toml", "lake-manifest.json", "lean-toolchain", "package.py",
    "run_campaign.cmd", "stop_campaign.cmd",
}
# These are relative paths, not a global directory-name sweep. References may
# recover historical evidence from archive/ or work/transactions/, but never
# host transcripts, private credentials or temporary workspaces.
REVIEWED_EXCLUDE_RELS = {
    "tmp": "temporary-workspace", "scratch": "temporary-workspace",
    "work/tmp": "temporary-workspace", "work/scratch": "temporary-workspace",
    "audit_meta": "previous-package-metadata",
    "runtime_snapshot": "previous-package-snapshot",
    "_audit_pack_2026-09-25": "previous-package-staging",
    "campaign/runtime/agent_bridge_audit.jsonl": "host-transcript",
    "campaign/runtime/hook_audit.jsonl": "host-transcript",
    "campaign/runtime/supervisor.jsonl": "host-debug-log",
    "tools/campaign/runtime": "host-runtime-mirror",
}
HEAVY_EXCLUDE_RELS = {"archive", "work/transactions"}
CURRENT_RUNTIME_PREFIXES = {
    "work/probes", "work/receipts", "work/ci", "work/agents", "work/logs",
    "work/resume", "work/handoffs", "work/build_requests",
    "work/wave20260924", "work/wave20260925",
}
REFERENCE_TEXT_EXTS = {".json", ".jsonl", ".md", ".tex"}
SECRET_TEXT_EXTS = REFERENCE_TEXT_EXTS | {
    ".txt", ".log", ".toml", ".yaml", ".yml", ".py", ".sh", ".ps1",
    ".cmd", ".ts", ".bib", ".bbl", ".patch", ".lean",
}
SECRET_MAX_FILE_BYTES = 16 * 1024 * 1024
# N02's existing lease-token format, private keys and common runtime API keys.
# Reports contain rule names and relative paths only, never matched bytes.
SECRET_RULES = {
    "lease-token": re.compile(r"WLEASE2_[A-Za-z0-9_\-]{8,}"),
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "runtime-api-key": re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}"),
}

EXCLUDE_EXTS = {
    ".olean",
    ".ilean",
    ".o",
    ".obj",
    ".ir",
    ".c",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".aux",
    ".log",
    ".toc",
    ".fls",
    ".fdb_latexmk",
    ".out",
}

IMAGE_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".webp",
    ".tif",
    ".tiff",
}

ARTICLE_IMAGE_PREFIX = "article/"

EXCLUDE_FILES = {
    LEGACY_OUT_NAME,
    OUT_NAME,
    TMP_NAME,
    "tasks.jsonl.bak_empty_pad",
}

# 嵌套归档默认拒绝；确有需要的显式加入。
NESTED_ARCHIVE_ALLOWLIST: set[str] = set()
NESTED_ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".7z", ".rar", ".whl", ".jar"}

MACHINE_TRUTH_NAMES = {
    "objects.jsonl",
    "theorems.jsonl",
    "findings.jsonl",
    "conjectures.jsonl",
}

LEAN_SOURCE_ROOT = "FinitePGroups"

# 根锚点：存在即必须进入包。
ANCHOR_RELS = [
    "FinitePGroups.lean",
    "SmokeTest.lean",
    "lakefile.lean",
    "lakefile.toml",
    "lake-manifest.json",
    "lean-toolchain",
    "CLAUDE.md",
    "AGENTS.md",
    "README.md",
    "config/coordinator.toml",
    "docs/registry/base_contracts.json",
    "docs/registry/base_certificates.jsonl",
    "docs/registry/object_gates.jsonl",
    "package.py",
]

IMPORTANT_NAMES = {
    "CLAUDE.md",
    "CONSTITUTION.md",
    "ROADMAP.md",
    "AGENT_WORKFLOW.md",
    "DECISIONS.md",
    "RESEARCH_PROTOCOL.md",
    "STATUS.md",
    "COVERAGE.md",
    "THEOREM_REGISTRY.md",
    "DEPENDENCY_GRAPH.md",
    "DISPATCH_BOARD.md",
    "MATHEMATICAL_CONVENTIONS.md",
    "ThesisIssues.md",
    "TranscriptionIssues.md",
    "OPEN_PROBLEMS.md",
    "Q22_CANONICAL_VERDICT.md",
    "lakefile.lean",
    "lakefile.toml",
    "lake-manifest.json",
    "lean-toolchain",
    "FinitePGroups.lean",
    "SmokeTest.lean",
    "package.py",
}

STAGE_COPY_RETRIES = 3
STAGE_RETRY_SLEEP = 0.25

SNAPSHOT_REL = "runtime_snapshot/state.snapshot.sqlite"
META_DIR = "audit_meta"
MANIFEST_REL = f"{META_DIR}/MANIFEST.jsonl"
MANIFEST_SHA_REL = f"{META_DIR}/MANIFEST.sha256"
CERT_REL = f"{META_DIR}/CERTIFICATION.json"

# 无 manifest 条目的自指文件（MANIFEST 不能登记自己）。
SELF_REFERENT_META = {MANIFEST_REL, MANIFEST_SHA_REL}


class PackagingError(Exception):
    def __init__(self, failures: list[str]):
        self.failures = list(failures)
        super().__init__("; ".join(self.failures))


# ============================================================
# 基础工具
# ============================================================

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_under(rel: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return rel == prefix or rel.startswith(prefix + "/")


def run_cmd(args: list[str], cwd: Path) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return proc.returncode, proc.stdout
    except Exception as exc:
        return 127, f"{type(exc).__name__}: {exc}\n"


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", errors="replace")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ============================================================
# 目录级剪枝（discovery 与独立枚举共用同一策略）
# ============================================================

def protected_path_reason(rel: str) -> str:
    parts = rel.split("/")
    name = parts[-1].lower()
    if any(p in HARD_EXCLUDE_DIRS or p in {".aws", ".ssh", ".gnupg"} for p in parts):
        return "private-or-cache-directory"
    for prefix, reason in REVIEWED_EXCLUDE_RELS.items():
        if is_under(rel, prefix):
            return reason
    if (name == ".env" or name.startswith(".env.")
            or name in {"credentials.json", "credentials", "auth.json", "token.json"}
            or Path(name).suffix in {".key", ".pem", ".p12", ".pfx"}):
        return "private-credentials"
    if name.endswith("-claim.txt"):
        return "private-worker-lease"
    if any(rel == p or rel.endswith("/" + p) for p in {"external/wen1.raw", "external/openai_head.raw"}):
        return "exploratory-downloaded-host-page"
    if Path(name).suffix in {".sqlite", ".db"}:
        return "raw-runtime-database"
    if name.endswith(".jsonl") and name.startswith(("rollout-", "session-", "transcript")):
        return "host-transcript"
    return ""


def included_by_policy(rel: str) -> bool:
    return (rel in ROOT_INCLUDE_NAMES
            or any(is_under(rel, p) for p in SOURCE_PREFIXES | CURRENT_RUNTIME_PREFIXES))


def inclusion_reason(rel: str) -> str:
    if is_under(rel, "FinitePGroups") or rel.endswith(".lean"):
        return "production-or-project-lean-source"
    if is_under(rel, "article"):
        return "primary-source-evidence"
    if is_under(rel, "docs/registry"):
        return "authoritative-registry"
    if is_under(rel, "docs"):
        return "canonical-governance-and-referenced-evidence"
    if is_under(rel, "config"):
        return "canonical-configuration"
    if is_under(rel, "work"):
        return "reviewed-runtime-evidence"
    return "reviewed-project-source"


def prune_dirnames(
    rel_dir: str, dirnames: list[str]
) -> tuple[list[str], list[tuple[str, str]]]:
    """返回 (保留目录, [(被剪目录相对路径, 原因)])。"""
    kept: list[str] = []
    pruned: list[tuple[str, str]] = []

    for d in dirnames:
        sub = f"{rel_dir}/{d}" if rel_dir else d

        protected = protected_path_reason(sub)
        if protected:
            pruned.append((sub, protected))
            continue

        if sub in HEAVY_EXCLUDE_RELS:
            pruned.append((sub, "heavy-history"))
            continue

        # work/ 下只保留运行态前沿前缀（或其祖先）。
        if is_under(sub, "work") and not sub == "work":
            on_frontier = any(
                is_under(sub, p) or is_under(p, sub)
                for p in CURRENT_RUNTIME_PREFIXES
            )
            if not on_frontier:
                pruned.append((sub, "work-non-runtime-frontier"))
                continue

        if not (included_by_policy(sub)
                or any(is_under(p, sub) for p in SOURCE_PREFIXES | CURRENT_RUNTIME_PREFIXES)):
            pruned.append((sub, "outside-reviewed-source-scope"))
            continue
        kept.append(d)

    return kept, pruned


# ============================================================
# 文件级排除
# ============================================================

def should_exclude(rel: str) -> tuple[bool, str]:
    name = rel.rsplit("/", 1)[-1]
    suffix = Path(name).suffix.lower()

    protected = protected_path_reason(rel)
    if protected:
        return True, protected
    # Production and primary source evidence are never sacrificed for size.
    if is_under(rel, "FinitePGroups") and suffix == ".lean":
        return False, ""

    if name in EXCLUDE_FILES or name.endswith(".zip.tmp"):
        return True, "excluded-file"

    if name.startswith("FinitePGroups") and suffix == ".zip":
        return True, "package-zip"

    if rel.endswith(".synctex.gz"):
        return True, "latex-artifact"

    if suffix in EXCLUDE_EXTS:
        return True, "build-artifact"

    if suffix in NESTED_ARCHIVE_EXTS and rel not in NESTED_ARCHIVE_ALLOWLIST:
        return True, "nested-archive"

    if name.endswith((".tmp", ".part", ".sqlite-wal", ".sqlite-shm")):
        return True, "transient-file"

    if not included_by_policy(rel):
        return True, "outside-reviewed-source-scope"

    # work/ 下不在运行态前沿的文件（目录层已剪枝，这里兜底根层散文件）。
    if is_under(rel, "work") and not any(
        is_under(rel, p) for p in CURRENT_RUNTIME_PREFIXES
    ):
        return True, "work-non-runtime-frontier"

    # Primary source figures/PDFs and human review PDFs are evidence. Other
    # PDFs enter only when an exact local evidence reference requires them.
    if suffix == ".pdf" and not rel.startswith(("article/", "human_check/")):
        return True, "unreferenced-pdf"

    return False, ""



# ============================================================
# DISCOVERY
# ============================================================

def discover_files(
    root: Path, selection: dict | None = None,
) -> tuple[list[str], dict[str, int], list[tuple[str, str]]]:
    """返回 (纳入文件相对路径列表, 排除计数, 整树剪枝记录)。"""
    included: list[str] = []
    excluded_stats: dict[str, int] = {}
    pruned_trees: list[tuple[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        if rel_dir == ".":
            rel_dir = ""

        kept, pruned = prune_dirnames(rel_dir, dirnames)
        dirnames[:] = kept
        pruned_trees.extend(pruned)

        for fn in filenames:
            rel = f"{rel_dir}/{fn}" if rel_dir else fn

            excluded, reason = should_exclude(rel)
            if excluded:
                excluded_stats[reason] = excluded_stats.get(reason, 0) + 1
                continue

            included.append(rel)

    selected, closure = evidence_reference_closure(root, set(included))
    if selection is not None:
        selection.update(closure)
        selection["included_reasons"] = {
            rel: ("exact-local-evidence-reference" if rel not in included else inclusion_reason(rel))
            for rel in sorted(selected)
        }
    return sorted(selected), excluded_stats, pruned_trees


def local_reference(root: Path, source: str, value: str, relative_link: bool = False) -> str | None:
    value = unquote(value.strip().strip("`\"'"))
    value = value.split("#", 1)[0].split("?", 1)[0]
    value = re.sub(r":\d+(?:-\d+)?$", "", value).rstrip(".,;")
    if (not value or len(value) > 512 or "\n" in value or "\r" in value
            or ":" in value or "\\" in value or any(c in value for c in "<>*{}")):
        return None
    if value.startswith("/"):
        return None
    if "/" not in value and not Path(value).suffix:
        return None
    candidates = ([root / Path(source).parent / value, root / value]
                  if relative_link else [root / value, root / Path(source).parent / value])
    valid = []
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_relative_to(root.resolve()):
            rel = resolved.relative_to(root.resolve()).as_posix()
            valid.append(rel)
            if resolved.is_file():
                return rel
    return valid[0] if valid else None


def file_references(root: Path, rel: str, declared_evidence: bool = False) -> list[tuple[str, bool]]:
    path = root / rel
    suffix = path.suffix.lower()
    if suffix not in REFERENCE_TEXT_EXTS:
        return []
    raw = path.read_text(encoding="utf-8-sig", errors="replace")
    references: set[tuple[str, bool]] = set()
    def add(value: str, required: bool = False, relative_link: bool = False) -> None:
        target = local_reference(root, rel, value, relative_link)
        if target:
            references.add((target, required))
    def visit(value, key: str = "", required: bool = False) -> None:
        if isinstance(value, dict):
            bound = isinstance(value.get("sha256"), str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", value["sha256"]))
            for k, v in value.items():
                visit(v, k, (bound and k == "path") or k in {"source_file", "source_files"})
        elif isinstance(value, list):
            for v in value:
                visit(v, key, required)
        elif isinstance(value, str):
            if (key in {"path", "source_file", "source_files", "read_set", "write_set"}
                    or value.startswith(tuple(p + "/" for p in SOURCE_PREFIXES | {"work", "archive", "output"}))):
                add(value, required)
    structured_scope = (is_under(rel, "docs/registry") or declared_evidence
                        or any(is_under(rel, p) for p in {"work/receipts", "work/handoffs", "work/build_requests", "work/ci"}))
    # Historical inventory/cleanup JSON records are retained as records; their
    # path/hash census is not a declaration of current evidence dependencies.
    if suffix in {".json", ".jsonl"} and structured_scope:
        try:
            docs = ([json.loads(line) for line in raw.splitlines()
                     if line.strip() and not line.lstrip().startswith("#")]
                    if suffix == ".jsonl" else [json.loads(raw)])
            for doc in docs:
                visit(doc)
        except (ValueError, TypeError):
            # Malformed registries remain visible; their authority checker is
            # responsible for schema validity, not the packager's path scanner.
            pass
    if suffix == ".md":
        for value in re.findall(r"\[[^\]]*\]\(([^)]+)\)", raw):
            add(value.strip().split(' "', 1)[0], relative_link=True)
    return sorted(references)


def evidence_reference_closure(root: Path, selected: set[str]) -> tuple[set[str], dict]:
    selected = set(selected)
    pending = list(sorted(selected))
    checked: set[str] = set()
    added: dict[str, list[str]] = {}
    unresolved: set[tuple[str, str, str]] = set()
    required_failures: set[tuple[str, str, str]] = set()
    reference_count = 0
    while pending:
        source = pending.pop()
        if source in checked:
            continue
        checked.add(source)
        for target, required in file_references(root, source, source in added):
            reference_count += 1
            reason = protected_path_reason(target)
            suffix = Path(target).suffix.lower()
            if suffix in NESTED_ARCHIVE_EXTS and target not in NESTED_ARCHIVE_ALLOWLIST:
                reason = "nested-archive"
            if suffix in EXCLUDE_EXTS - {".log", ".out"}:
                reason = "build-artifact"
            if not reason and not (root / target).is_file():
                reason = "missing-local-reference"
            if reason:
                record = (source, target, reason)
                unresolved.add(record)
                if required:
                    required_failures.add(record)
                continue
            if target not in selected:
                selected.add(target)
                pending.append(target)
                added.setdefault(target, []).append(source)
            elif target in added and source not in added[target]:
                added[target].append(source)
    encode = lambda rows: [{"source": s, "target": t, "reason": r} for s, t, r in sorted(rows)]
    return selected, {
        "schema": "AUDIT_PACKAGE_SELECTION_V1",
        "purpose": "Source, canonical governance, registered evidence closure and controlled SQLite backup",
        "source_prefixes": sorted(SOURCE_PREFIXES),
        "runtime_evidence_prefixes": sorted(CURRENT_RUNTIME_PREFIXES),
        "protected_exclusions": dict(sorted(REVIEWED_EXCLUDE_RELS.items())),
        "closure_status": "INCOMPLETE" if required_failures else "REQUIRED_REFERENCES_PRESENT",
        "reference_count": reference_count,
        "evidence_added": {r: sorted(s) for r, s in sorted(added.items())},
        "unresolved_references": encode(unresolved),
        "required_reference_failures": encode(required_failures),
        "note": "Unresolved narrative/history links are reported, not repaired; no reference overrides privacy exclusions.",
    }


def secret_check(stage: Path) -> dict:
    hits = []
    oversized = []
    checked = 0
    for path in sorted(stage.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SECRET_TEXT_EXTS:
            continue
        rel = path.relative_to(stage).as_posix()
        if path.stat().st_size > SECRET_MAX_FILE_BYTES:
            oversized.append(rel)
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        checked += 1
        for name, pattern in SECRET_RULES.items():
            count = len(pattern.findall(raw))
            if count:
                hits.append({"path": rel, "rule": name, "count": count})
    return {"status": "FAIL" if hits or oversized else "PASS", "checked_files": checked,
            "max_file_bytes": SECRET_MAX_FILE_BYTES, "findings": hits,
            "oversized_unchecked_files": oversized,
            "note": "Bounded lexical check only; SQLite backup is controlled runtime evidence and is not text-scanned."}


def enumerate_expected(root: Path) -> tuple[set[str], set[str]]:
    """Enumerate mandatory production and authoritative registries independently."""
    lean = {p.relative_to(root).as_posix() for p in (root / LEAN_SOURCE_ROOT).rglob("*.lean")
            if p.is_file()}
    truth = {p.relative_to(root).as_posix() for p in (root / "docs/registry").glob("*.jsonl")
             if p.is_file() and p.name in MACHINE_TRUTH_NAMES}
    return lean, truth


# ============================================================
# 角色分类（仅用于 MANIFEST / 审计，不是安全决策）
# ============================================================

def classify_role(rel: str) -> list[str]:
    name = rel.rsplit("/", 1)[-1]
    suffix = Path(name).suffix.lower()
    roles: list[str] = []

    if suffix == ".lean":
        roles.append("LEAN_SOURCE")

    if name in MACHINE_TRUTH_NAMES:
        roles.append("MACHINE_TRUTH")

    if "registry/" in rel:
        roles.append("REGISTRY")

    if rel.startswith("docs/"):
        roles.append("GOVERNANCE")

    if rel.startswith("Research/"):
        roles.append("RESEARCH")

    if rel.startswith("human_check/"):
        roles.append("HUMAN_PROJECTION")

    if rel.startswith("campaign/"):
        roles.append("CURRENT_CAMPAIGN")

    if rel.startswith("tools/coordinator/"):
        roles.append("COORDINATOR")

    if rel.startswith("tools/"):
        roles.append("TOOLING")

    if rel.startswith("work/probes/"):
        roles.append("PROOF_FRONTIER")

    if rel.startswith("work/receipts/"):
        roles.append("BUILD_EVIDENCE")

    if rel.startswith("work/ci/"):
        roles.append("CI_EVIDENCE")

    if rel.startswith("work/agents/"):
        roles.append("AGENT_HANDOFF")

    if rel.startswith("work/logs/"):
        roles.append("RUNTIME_LOG")

    if rel.startswith("article/"):
        roles.append("SOURCE_PROJECTION")

    if name in IMPORTANT_NAMES:
        roles.append("ANCHOR")

    if not roles:
        roles.append("PROJECT_FILE")

    return sorted(set(roles))


# ============================================================
# STAGING FREEZE
# ============================================================

def stable_freeze_file(src: Path, dst: Path) -> None:
    """带稳定性校验的冻结复制。

    复制前后各 stat 一次源文件；若源在复制窗口内变化或复制结果
    不完整，则视为一次失败尝试。重试耗尽后抛出，绝不静默漏掉。
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    part = dst.with_name(dst.name + ".part")

    last_error = "unknown capture failure"

    for attempt in range(1, STAGE_COPY_RETRIES + 1):
        try:
            before = src.stat()
            shutil.copy2(src, part)
            after = src.stat()

            if (before.st_size, before.st_mtime_ns) != (
                after.st_size,
                after.st_mtime_ns,
            ):
                last_error = (
                    f"source changed during copy "
                    f"(attempt {attempt}/{STAGE_COPY_RETRIES})"
                )
                part.unlink(missing_ok=True)
                time.sleep(STAGE_RETRY_SLEEP)
                continue

            if not part.is_file() or part.stat().st_size != before.st_size:
                last_error = f"incomplete copy (attempt {attempt})"
                part.unlink(missing_ok=True)
                continue

            os.replace(part, dst)
            return

        except FileNotFoundError as exc:
            last_error = f"source vanished: {exc}"
            part.unlink(missing_ok=True)
            time.sleep(STAGE_RETRY_SLEEP)
        except OSError as exc:
            last_error = f"copy error: {exc}"
            part.unlink(missing_ok=True)
            time.sleep(STAGE_RETRY_SLEEP)

    raise PackagingError([f"cannot freeze {src}: {last_error}"])


def stage_project_files(
    root: Path, stage: Path, files: list[str], selection: dict | None = None
) -> list[dict]:
    """把 discovery 结果复制到 stage/project/，只从冻结副本取哈希。"""
    project = stage / "project"
    entries: list[dict] = []

    for rel in files:
        src = root / rel
        dst = project / rel
        if not src.resolve().is_relative_to(root.resolve()):
            raise PackagingError([f"selected file escapes project root: {rel}"])

        stable_freeze_file(src, dst)

        entries.append(
            {
                "path": rel,
                "size": dst.stat().st_size,
                "sha256": sha256_file(dst),
                "roles": classify_role(rel),
                "reason": (selection or {}).get("included_reasons", {}).get(rel, inclusion_reason(rel)),
                "evidence_referenced_by": (selection or {}).get("evidence_added", {}).get(rel, []),
            }
        )

    return entries


def staged_rel_set(stage: Path) -> set[str]:
    project = stage / "project"
    if not project.is_dir():
        return set()
    return {
        p.relative_to(project).as_posix()
        for p in project.rglob("*")
        if p.is_file()
    }


# ============================================================
# SQLite 一致性 snapshot（fail-closed，无 raw-copy fallback）
# ============================================================

def coord_backup(src: Path, dst: Path) -> None:
    """sqlite3 backup API。独立函数，便于测试注入故障。

    注意：sqlite3.Connection 的上下文管理器只提交事务、不关闭连接；
    Windows 下未关闭的连接会锁住文件，必须显式 close。
    """
    src_uri = f"{src.as_uri()}?mode=ro"
    source = sqlite3.connect(src_uri, uri=True)
    try:
        target = sqlite3.connect(dst)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()


def sqlite_quick_check(path: Path) -> str:
    """返回 'ok' 或失败描述。异常也视为失败。"""
    try:
        conn = sqlite3.connect(path)
        try:
            rows = conn.execute("PRAGMA quick_check").fetchall()
        finally:
            conn.close()
    except Exception as exc:
        return f"error: {type(exc).__name__}: {exc}"

    values = [r[0] for r in rows]
    if values == ["ok"]:
        return "ok"
    return "quick_check: " + "; ".join(values[:5])


def snapshot_coord_db(
    root: Path, stage: Path
) -> tuple[dict | None, Path]:
    """生成 .coord/state.sqlite 的一致性快照。

    源库存在但快照失败 => 抛出（正式打包失败）。
    源库不存在 => 返回 (None, 目标路径)。
    """
    src = root / ".coord" / "state.sqlite"
    dst = stage / "runtime_snapshot" / "state.snapshot.sqlite"

    if not src.is_file():
        return None, dst

    dst.parent.mkdir(parents=True, exist_ok=True)

    try:
        coord_backup(src, dst)
    except Exception as exc:
        dst.unlink(missing_ok=True)
        raise PackagingError(
            [
                "sqlite backup failed (no raw-copy fallback allowed): "
                f"{type(exc).__name__}: {exc}"
            ]
        ) from exc

    result = sqlite_quick_check(dst)
    if result != "ok":
        dst.unlink(missing_ok=True)
        raise PackagingError(
            [f"sqlite snapshot quick_check failed: {result}"]
        )

    entry = {
        "path": SNAPSHOT_REL,
        "size": dst.stat().st_size,
        "sha256": sha256_file(dst),
        "roles": ["COORDINATOR_STATE", "MACHINE_TRUTH"],
        "reason": "sqlite-consistent-snapshot:.coord/state.sqlite",
    }
    return entry, dst


# ============================================================
# 完整性检查（精确集合一致）
# ============================================================

def integrity_failures(
    root: Path,
    stage: Path,
    expected_lean: set[str],
    expected_truth: set[str],
    staged: set[str],
) -> list[str]:
    failures: list[str] = []

    staged_lean = {
        r
        for r in staged
        if r.endswith(".lean") and is_under(r, LEAN_SOURCE_ROOT)
    }

    missing_lean = sorted(expected_lean - staged_lean)
    extra_lean = sorted(staged_lean - expected_lean)

    if missing_lean:
        failures.append(
            "production Lean missing from stage: "
            + ", ".join(missing_lean[:20])
            + (f" (+{len(missing_lean) - 20} more)" if len(missing_lean) > 20 else "")
        )
    if extra_lean:
        failures.append(
            "unexpected staged Lean outside inventory: "
            + ", ".join(extra_lean[:20])
        )

    staged_truth = {r for r in staged if Path(r).name in MACHINE_TRUTH_NAMES}
    missing_truth = sorted(expected_truth - staged_truth)
    if missing_truth:
        failures.append(
            "machine truth missing from stage: " + ", ".join(missing_truth)
        )

    for anchor in ANCHOR_RELS:
        if (root / anchor).is_file() and anchor not in staged:
            failures.append(f"anchor missing from stage: {anchor}")

    return failures


# ============================================================
# human_check freshness
# ============================================================

def check_human_check(root: Path) -> tuple[str, str]:
    """返回 (状态, 详情)；状态为 fresh / stale / absent。"""
    script = root / "human_check" / "update.py"

    if not script.is_file():
        return "absent", "human_check/update.py not found; skipped"

    proc = subprocess.run(
        [sys.executable, str(script), "--check"],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    detail = (proc.stdout or proc.stderr or "").strip()
    first = detail.splitlines()[0] if detail else "no output"

    if proc.returncode == 0:
        return "fresh", first
    if "INCONSISTENCY" in first or "inconsistency" in detail:
        return "inconsistent", detail.splitlines()[0] if detail else "semantic inconsistency"
    return "stale", first


def live_tree_health(root: Path) -> str:
    """Read the canonical B3 tree status with source content fingerprint verification (FPG5-004)."""
    db = root / ".coord" / "state.sqlite"
    if not db.is_file():
        return "UNKNOWN"
    try:
        uri = f"file:{db.resolve().as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        meta_row = conn.execute(
            "SELECT value FROM meta WHERE key='tree_health'"
        ).fetchone()
        meta_health = str(meta_row[0] if meta_row else "UNKNOWN").upper()
        if meta_health != "TREE_GREEN":
            conn.close()
            return meta_health

        # Verify that the latest B3 build matches the current project sources fingerprint (FPG5-004)
        b3_row = conn.execute(
            "SELECT content_fingerprint, exit_code, state FROM builds "
            "WHERE build_kind='LAKE_PROJECT_CHECK' OR target_key LIKE '%lake build%' "
            "ORDER BY started_at DESC LIMIT 1"
        ).fetchone()
        conn.close()

        if b3_row is None or b3_row["exit_code"] != 0 or b3_row["state"] != "DONE":
            return "UNKNOWN"

        try:
            from tools.coordinator.build_neg_cache import project_sources_fingerprint
        except ImportError:
            try:
                from coordinator.build_neg_cache import project_sources_fingerprint
            except ImportError:
                import sys
                sys.path.insert(0, str(root / "tools" / "coordinator"))
                from build_neg_cache import project_sources_fingerprint

        curr_fp = project_sources_fingerprint(root)
        fp_data = json.loads(b3_row["content_fingerprint"] or "{}")
        b3_sources_hash = (fp_data.get("neg_cache") or {}).get("project_sources_hash", "")

        if not b3_sources_hash or b3_sources_hash != curr_fp:
            # Sources changed since last B3 build; historical B3 cannot certify current tree
            return "STALE"

        return "TREE_GREEN"
    except Exception:
        return "UNKNOWN"



def legacy_core_semantics(root: Path) -> dict:
    """Historical registry labels only; this performs no new semantic review."""
    result = {"status": "UNAVAILABLE", "scope": "HISTORICAL_IN_CORE_REGISTRY_LABELS_ONLY",
              "authority": "docs/registry/objects.jsonl", "in_core_count": None,
              "label_certified_count": None, "labels_all_certified": False,
              "note": "Historical labels do not certify current basis exports or the full thesis."}
    try:
        rows = [json.loads(line) for line in (root / result["authority"]).read_text(encoding="utf-8-sig").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
        core = [r for r in rows if r.get("core_status") == "IN_CORE"]
        certified = [r for r in core if r.get("object_semantic") == "OBJECT_SEMANTICALLY_CERTIFIED"]
        result.update(status="REGISTRY_LABELS_CAPTURED", in_core_count=len(core),
                      label_certified_count=len(certified), labels_all_certified=bool(core) and len(core) == len(certified))
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return result


def current_basis_status(root: Path) -> dict:
    """Read the same authority as trusted_base.py, over the frozen project copy."""
    authority = "tools/coordinator/basis_portfolio.py:report"
    try:
        coord = Path(__file__).resolve().parent / "tools/coordinator"
        if str(coord) not in sys.path:
            sys.path.insert(0, str(coord))
        from basis_portfolio import report
        result = report(root)
        return {"schema": result["schema"], "authority": authority, "structure_check": "PASS",
                "assurance_state": result["assurance_state"],
                "base_export_ready": result["base_export_ready"], "counts": result["counts"],
                "full_thesis_claim_allowed": False,
                "full_thesis_authority": result["full_thesis_authority"],
                "assets": [{"asset_id": a["asset_id"], "evidence_status": a["current_evidence"]["status"],
                            "export_ready": a["export_ready"]} for a in result["assets"].values()]}
    except (ImportError, OSError, ValueError, TypeError, KeyError) as exc:
        return {"authority": authority, "structure_check": "UNAVAILABLE",
                "assurance_state": "UNKNOWN", "base_export_ready": False, "counts": None,
                "full_thesis_claim_allowed": False, "error_type": type(exc).__name__}


# ============================================================
# audit_meta
# ============================================================

def generate_audit_meta(
    root: Path,
    stage: Path,
    entries: list[dict],
    excluded_stats: dict[str, int],
    pruned_trees: list[tuple[str, str]],
    summary: dict,
) -> None:
    meta = stage / META_DIR
    meta.mkdir(parents=True, exist_ok=True)

    write_text(
        meta / "PACKAGE_INFO.json",
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "generated_at_utc": utc_now_iso(),
                "project_root": str(root),
                "output_name": summary.get("output_name") or Path(summary.get("out", OUT_NAME)).name,
                "mode": summary.get("mode", "strict"),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
    )

    commands = {
        "GIT_STATUS.txt": ["git", "status", "--short"],
        "GIT_DIFF_STAT.txt": ["git", "diff", "--stat"],
        "GIT_LOG.txt": [
            "git",
            "log",
            "-20",
            "--date=iso",
            "--pretty=format:%h %ad %an %s",
        ],
        "UNTRACKED.txt": [
            "git",
            "ls-files",
            "--others",
            "--exclude-standard",
        ],
        "LEAN_VERSION.txt": ["lake", "env", "lean", "--version"],
        "LAKE_VERSION.txt": ["lake", "--version"],
    }

    for filename, cmd in commands.items():
        code, output = run_cmd(cmd, cwd=root)
        write_text(
            meta / filename,
            f"$ {' '.join(cmd)}\nexit_code={code}\n\n{output}",
        )

    write_text(meta / "GIT_DIFF.patch",
               "Raw working-tree patches are omitted; the frozen selected files and MANIFEST bind reviewable bytes.\n")
    write_text(meta / "SELECTION_SCOPE.json",
               json.dumps(summary.get("selection_scope", {}), ensure_ascii=False, indent=2) + "\n")

    # TREE / STATS
    top_counts: dict[str, int] = {}
    for item in entries:
        top = item["path"].split("/", 1)[0]
        top_counts[top] = top_counts.get(top, 0) + 1

    lines = [
        "FinitePGroups audit package tree summary",
        "",
        f"included_files = {len(entries)}",
        f"source_lean_count = {summary.get('source_lean_count', 0)}",
        f"staged_lean_count = {summary.get('staged_lean_count', 0)}",
        "",
        "Top-level counts:",
    ]
    for key in sorted(top_counts):
        lines.append(f"  {key}: {top_counts[key]}")

    lines += ["", "Excluded file counts by reason:"]
    for key in sorted(excluded_stats):
        lines.append(f"  {key}: {excluded_stats[key]}")

    lines += ["", "Pruned whole trees (never walked per-file):"]
    if pruned_trees:
        for rel, reason in sorted(pruned_trees):
            lines.append(f"  {rel}  [{reason}]")
    else:
        lines.append("  (none)")

    write_text(meta / "TREE.txt", "\n".join(lines) + "\n")

    # LARGEST_FILES：Top 20（不设全局 size cap，只报告）
    largest = sorted(entries, key=lambda x: x["size"], reverse=True)[:20]
    lines = ["Top 20 largest included files:", ""]
    for item in largest:
        lines.append(f"{item['size']:>14}  {item['path']}")
    write_text(meta / "LARGEST_FILES.txt", "\n".join(lines) + "\n")


# ============================================================
# MANIFEST / CERTIFICATION / ZIP
# ============================================================

def check_manifest_unique(entries: list[dict]) -> list[str]:
    seen: dict[str, int] = {}
    for item in entries:
        seen[item["path"]] = seen.get(item["path"], 0) + 1
    dupes = sorted(p for p, n in seen.items() if n > 1)
    if dupes:
        return ["duplicate manifest paths: " + ", ".join(dupes[:10])]
    return []


def assemble_manifest(
    stage: Path,
    project_entries: list[dict],
    runtime_entries: list[dict],
) -> list[dict]:
    """项目条目 + 运行时快照条目 + audit_meta 条目。

    AUDIT_METADATA 只扫描 audit_meta/；MANIFEST 自指文件与
    CERTIFICATION（稍后写入）不在此列。
    """
    entries = list(project_entries) + list(runtime_entries)

    meta = stage / META_DIR
    if meta.is_dir():
        for path in sorted(meta.rglob("*")):
            if not path.is_file():
                continue
            rel = f"{META_DIR}/{path.relative_to(meta).as_posix()}"
            if rel in SELF_REFERENT_META or rel == CERT_REL:
                continue
            entries.append(
                {
                    "path": rel,
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                    "roles": ["AUDIT_METADATA"],
                    "reason": "generated-by-package.py",
                }
            )

    return sorted(entries, key=lambda x: x["path"])


def manifest_bytes(entries: list[dict]) -> bytes:
    out = []
    for item in entries:
        out.append(json.dumps(item, ensure_ascii=False, sort_keys=True))
    return ("\n".join(out) + "\n").encode("utf-8")


def write_manifest_files(stage: Path, entries: list[dict]) -> None:
    mb = manifest_bytes(entries)
    manifest_path = stage / META_DIR / "MANIFEST.jsonl"
    manifest_path.write_bytes(mb)
    write_text(
        stage / META_DIR / "MANIFEST.sha256",
        f"{sha256_bytes(mb)}  {MANIFEST_REL}\n",
    )


def build_zip(stage: Path, tmp_zip: Path) -> None:
    """只从 stage 写 ZIP；绝不回读活动 ROOT。"""
    tmp_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(
        tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as zf:
        for path in sorted(stage.rglob("*")):
            if not path.is_file():
                continue
            arc = path.relative_to(stage).as_posix()
            if arc.startswith("project/"):
                arc = arc[len("project/") :]
            zf.write(path, arc)


def verify_zip(zpath: Path, expect_snapshot: bool) -> list[str]:
    """从 ZIP 字节本身做全量复验。返回失败列表（空 = 通过）。"""
    failures: list[str] = []

    try:
        zf = zipfile.ZipFile(zpath)
    except Exception as exc:
        return [f"cannot open zip: {exc}"]

    with zf:
        bad = zf.testzip()
        if bad is not None:
            failures.append(f"zip integrity (testzip) failed at: {bad}")
            return failures

        names = zf.namelist()
        if len(names) != len(set(names)):
            failures.append("zip contains duplicate member names")

        required = [
            f"{META_DIR}/PACKAGE_INFO.json",
            MANIFEST_REL,
            MANIFEST_SHA_REL,
            CERT_REL,
        ]
        if expect_snapshot:
            required.append(SNAPSHOT_REL)

        for rel in required:
            if rel not in names:
                failures.append(f"required member missing from zip: {rel}")

        if failures:
            return failures

        try:
            mb = zf.read(MANIFEST_REL)
        except Exception as exc:
            failures.append(f"cannot read MANIFEST from zip: {exc}")
            return failures

        try:
            entries = [
                json.loads(line) for line in mb.decode("utf-8").splitlines()
            ]
        except Exception as exc:
            failures.append(f"cannot parse MANIFEST: {exc}")
            return failures

        name_set = set(names)
        entry_paths = [e["path"] for e in entries]

        dupes = {p for p in entry_paths if entry_paths.count(p) > 1}
        if dupes:
            failures.append(
                "duplicate paths in MANIFEST: " + ", ".join(sorted(dupes)[:10])
            )

        # ZIP 内容必须恰好是 MANIFEST 条目 + 两个自指文件。
        expected_members = set(entry_paths) | SELF_REFERENT_META
        if name_set != expected_members:
            extra = sorted(name_set - expected_members)
            missing = sorted(expected_members - name_set)
            if extra:
                failures.append(
                    "zip members not in MANIFEST: " + ", ".join(extra[:10])
                )
            if missing:
                failures.append(
                    "MANIFEST entries missing from zip: "
                    + ", ".join(missing[:10])
                )

        # 逐文件从 ZIP 字节重算 SHA256。
        for e in entries:
            rel = e["path"]
            try:
                data = zf.read(rel)
            except Exception as exc:
                failures.append(f"cannot read {rel} from zip: {exc}")
                continue
            if len(data) != e.get("size"):
                failures.append(f"size mismatch in zip: {rel}")
            if sha256_bytes(data) != e.get("sha256"):
                failures.append(f"sha256 mismatch in zip: {rel}")

        # MANIFEST 自哈希
        try:
            sha_text = zf.read(MANIFEST_SHA_REL).decode("utf-8")
        except Exception as exc:
            failures.append(f"cannot read MANIFEST.sha256: {exc}")
            sha_text = ""
        if sha_text:
            recorded = sha_text.split()[0] if sha_text.split() else ""
            if recorded != sha256_bytes(mb):
                failures.append("MANIFEST.sha256 does not match MANIFEST bytes")

        # CERTIFICATION 结构检查
        try:
            cert = json.loads(zf.read(CERT_REL).decode("utf-8"))
            for key in (
                "schema_version",
                "generated_at",
                "mode",
                "PACKAGE_CERTIFIED",
                "LEAN_TREE_GREEN",
                "tree_health",
                "failures",
            ):
                if key not in cert:
                    failures.append(f"CERTIFICATION.json missing key: {key}")
            if cert.get("schema_version", 0) >= 6:
                for key in ("LEGACY_CORE_LABELS_CERTIFIED", "CURRENT_BASIS_EXPORT_READY",
                            "legacy_core_semantics", "current_basis", "thesis_completion", "selection_scope"):
                    if key not in cert:
                        failures.append(f"CERTIFICATION.json missing scoped key: {key}")
                if "SEMANTIC_CERTIFIED" in cert:
                    failures.append("schema 6 must not emit broad SEMANTIC_CERTIFIED")
                if cert.get("thesis_completion", {}).get("full_claim_allowed") is not False:
                    failures.append("audit package cannot authorize a full-thesis claim")
            elif "SEMANTIC_CERTIFIED" not in cert:
                failures.append("historical CERTIFICATION.json missing key: SEMANTIC_CERTIFIED")
        except Exception as exc:
            failures.append(f"CERTIFICATION.json unreadable: {exc}")

        # SQLite：从 ZIP 提取后 quick_check
        if expect_snapshot:
            with tempfile.TemporaryDirectory(
                prefix="audit-sqlite-verify-"
            ) as td:
                extracted = Path(td) / "state.snapshot.sqlite"
                try:
                    extracted.write_bytes(zf.read(SNAPSHOT_REL))
                    result = sqlite_quick_check(extracted)
                    if result != "ok":
                        failures.append(
                            "sqlite snapshot from zip failed quick_check: "
                            + result
                        )
                except Exception as exc:
                    failures.append(
                        f"cannot extract/verify snapshot from zip: {exc}"
                    )

    return failures


def make_certification(summary: dict, zip_gates: dict) -> dict:
    failures = list(summary.get("failures", []))
    zip_pending = zip_gates.get("pending", False)

    if zip_pending:
        failures = failures + ["zip post-build verification pending"]

    mode = summary["mode"]
    package_certified = (
        mode == "strict" and not failures and not zip_pending
    )

    notes = []
    if mode == "diagnostic":
        notes.append("diagnostic mode never certifies")

    legacy_semantics = summary["legacy_core_semantics"]
    basis = summary["current_basis"]
    package_integrity = {
        "status": "PASS" if package_certified else "FAIL",
        "mode": mode,
        "failures": failures,
    }
    root_build = {
        "status": "PASS" if summary.get("LEAN_TREE_GREEN") else "UNKNOWN",
        "tree_health": summary.get("tree_health", "UNKNOWN"),
    }
    cert_scope_build = {
        "status": "PASS" if summary.get("cert_scope_valid") is True else "UNKNOWN",
        "source_lean_count": summary["source_lean_count"],
        "staged_lean_count": summary["staged_lean_count"],
    }
    thesis_completion = {
        "status": "NOT_COMPLETE",
        "full_claim_allowed": False,
        "authority": basis.get("full_thesis_authority", "Main completion gate and its bound independent certificate"),
        "reason": "Audit packaging does not issue or verify the independent full-thesis completion certificate.",
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "mode": mode,
        "PACKAGE_CERTIFIED": package_certified,
        "LEAN_TREE_GREEN": bool(summary.get("LEAN_TREE_GREEN", False)),
        "tree_health": summary.get("tree_health", "UNKNOWN"),
        "LEGACY_CORE_LABELS_CERTIFIED": legacy_semantics["labels_all_certified"],
        "CURRENT_BASIS_EXPORT_READY": basis["base_export_ready"],
        "package_integrity": package_integrity,
        "legacy_core_semantics": legacy_semantics,
        "current_basis": basis,
        "selection_scope": summary.get("selection_scope", {}),
        "secret_check": summary.get("secret_check", {"status": "NOT_REQUESTED"}),
        "root_build": root_build,
        "cert_scope_build": cert_scope_build,
        "thesis_completion": thesis_completion,
        "source_lean_count": summary["source_lean_count"],
        "staged_lean_count": summary["staged_lean_count"],
        "machine_truth_anchors": summary["machine_truth_anchors"],
        "sqlite_snapshot": summary["sqlite_snapshot"],
        "human_check": summary["human_check"],
        "zip_verification": zip_gates,
        "duplicate_path_check": (
            "pending" if zip_pending else zip_gates.get("duplicate_path_check")
        ),
        "failures": failures,
        "notes": notes,
    }


def cleanup_old_packages(
    out_dir: Path,
    current_out: Path,
    prefix: str = DEFAULT_PREFIX,
    keep_old: bool = False,
) -> list[Path]:
    """删除目标目录下历史旧 zip 包（保留当前生成的最新包）。

    规则：
    - 仅扫描 out_dir（非递归，绝不误伤子目录）
    - 清理匹配 prefix*.zip、LEGACY_OUT_NAME 以及 *.zip.tmp 的旧文件
    - 严格排除当前最新生成的 current_out
    """
    if keep_old:
        return []
    removed: list[Path] = []
    current_resolved = current_out.resolve()
    if not out_dir.is_dir():
        return []
    for p in out_dir.iterdir():
        if not p.is_file():
            continue
        if p.resolve() == current_resolved:
            continue
        name = p.name
        is_old = (
            name == LEGACY_OUT_NAME
            or (name.startswith(prefix) and name.endswith(".zip"))
            or (name.startswith("FinitePGroups") and name.endswith(".zip"))
            or name.endswith(".zip.tmp")
            or (name.startswith("FinitePGroups") and name.endswith(".tmp"))
        )
        if is_old:
            try:
                p.unlink(missing_ok=True)
                removed.append(p)
            except OSError as err:
                print(f"[WARN] 删除旧包失败 {p.name}: {err}")
    return removed


# ============================================================
# 主流程
# ============================================================

def run(
    root: Path,
    mode: str = "strict",
    out: Path | None = None,
    prefix: str = DEFAULT_PREFIX,
    keep_old: bool = False,
    check_secrets: bool = False,
) -> dict:
    """执行完整打包流水线。成功返回 summary；失败抛 PackagingError。"""
    root = Path(root).resolve()
    if out is None:
        out = root / default_package_name(prefix=prefix)
    out = Path(out).resolve()
    tmp_zip = out.with_name(out.name + ".tmp")

    log: list[tuple[bool, str]] = []

    def ok(msg: str) -> None:
        log.append((True, msg))

    def fail(msg: str) -> None:
        log.append((False, msg))

    summary: dict = {
        "mode": mode,
        "out": str(out),
        "output_name": out.name,
        "failures": [],
        "source_lean_count": 0,
        "staged_lean_count": 0,
        "machine_truth_anchors": [],
        "sqlite_snapshot": {"present": False},
        "human_check": {"status": "unknown"},
        "LEAN_TREE_GREEN": False,
        "PACKAGE_CERT_LAYERS": None,
        "tree_health": "UNKNOWN",
        "legacy_core_semantics": {},
        "current_basis": {},
        "selection_scope": {},
        "secret_check": {"status": "NOT_REQUESTED"},
        "PACKAGE_CERTIFIED": False,
        "included_count": 0,
        "raw_bytes": 0,
        "zip_bytes": 0,
        "pruned_trees": [],
        "excluded_stats": {},
        "deleted_old_packages": [],
    }

    stage = Path(tempfile.mkdtemp(prefix="finitepgroups-audit-"))

    def flush_log() -> None:
        pending = list(log)
        log.clear()
        for good, msg in pending:
            print(f"[{'OK' if good else 'FAIL'}] {msg}")

    try:
        # ------------------------------------------------
        # 0. human_check freshness gate
        # ------------------------------------------------
        hc_status, hc_detail = check_human_check(root)
        summary["human_check"] = {"status": hc_status, "detail": hc_detail}

        if hc_status == "fresh":
            ok("HUMAN_CHECK_FRESH")
        elif hc_status == "absent":
            ok("human_check/update.py absent; freshness gate skipped")
        elif hc_status == "inconsistent":
            fail(f"HUMAN_CHECK_SEMANTIC_INCONSISTENCY: {hc_detail}")
            summary["failures"].append(f"human_check semantic inconsistency: {hc_detail}")
            flush_log()
            raise PackagingError(summary["failures"])
        elif mode == "strict":
            fail(f"HUMAN_CHECK_STALE: {hc_detail}")
            summary["failures"].append(f"human_check stale: {hc_detail}")
            flush_log()
            raise PackagingError(summary["failures"])
        else:
            ok(f"HUMAN_CHECK_STALE tolerated in diagnostic mode: {hc_detail}")

        tree_health = live_tree_health(root)
        summary["tree_health"] = tree_health
        summary["LEAN_TREE_GREEN"] = tree_health == "TREE_GREEN"
        if tree_health == "TREE_RED":
            if mode == "strict":
                fail("TREE_RED: package/certification blocked until B3 is green")
                summary["failures"].append("TREE_RED: package/certification blocked")
                flush_log()
                raise PackagingError(summary["failures"])
            ok("TREE_RED captured in diagnostic mode; package remains uncertified")
        if tree_health == "TREE_GREEN":
            ok("LEAN_TREE_GREEN")
        else:
            ok("LEAN_TREE_GREEN not asserted (no green B3 receipt)")

        # ------------------------------------------------
        # 1. DISCOVERY + 冻结开始时的机器真值枚举
        # ------------------------------------------------
        expected_lean, expected_truth = enumerate_expected(root)
        files, excluded_stats, pruned_trees = discover_files(root, summary["selection_scope"])
        closure_gaps = summary["selection_scope"]["required_reference_failures"]
        if closure_gaps:
            summary["failures"].append(f"required local evidence-reference gaps: {len(closure_gaps)} (see SELECTION_SCOPE.json)")
            if mode == "strict":
                raise PackagingError(summary["failures"])

        summary["excluded_stats"] = excluded_stats
        summary["pruned_trees"] = pruned_trees

        # ------------------------------------------------
        # 2. STAGING FREEZE（此后禁止回读活动 ROOT 做哈希/ZIP）
        # ------------------------------------------------
        project_entries = stage_project_files(root, stage, files, summary["selection_scope"])
        staged = staged_rel_set(stage)
        frozen_root = stage / "project"
        summary["legacy_core_semantics"] = legacy_core_semantics(frozen_root)
        summary["current_basis"] = current_basis_status(frozen_root)
        try:
            from scope_contracts import layered_package_certificates
            summary["PACKAGE_CERT_LAYERS"] = layered_package_certificates(
                frozen_root, archive_ok=None, build_scope_ok=summary.get("LEAN_TREE_GREEN"),
                object_scope_ok=summary["current_basis"]["base_export_ready"],
                source_corpus_ok=None, full_goal_ok=False,
            )
        except (ImportError, OSError, ValueError, TypeError, KeyError) as exc:
            summary["PACKAGE_CERT_LAYERS"] = {"error_type": type(exc).__name__}

        # ------------------------------------------------
        # 3. SQLite snapshot（backup-only + quick_check）
        # ------------------------------------------------
        runtime_entries: list[dict] = []
        coord_src = root / ".coord" / "state.sqlite"
        expect_snapshot = coord_src.is_file()

        snapshot_entry, snapshot_path = snapshot_coord_db(root, stage)
        if snapshot_entry is not None:
            runtime_entries.append(snapshot_entry)
            summary["sqlite_snapshot"] = {
                "present": True,
                "backup": "ok",
                "quick_check": "ok",
                "bytes": snapshot_entry["size"],
            }
            ok("coordinator sqlite snapshot + quick_check")
        elif expect_snapshot:
            # 理论上不可达：源存在但无条目 => 必然已抛错
            summary["failures"].append("sqlite source present but no snapshot")
        else:
            summary["sqlite_snapshot"] = {
                "present": False,
                "detail": ".coord/state.sqlite absent",
            }
            ok("no coordinator sqlite present; snapshot not required")

        # ------------------------------------------------
        # 4. 精确完整性检查
        # ------------------------------------------------
        staged_lean = {
            r
            for r in staged
            if r.endswith(".lean") and is_under(r, LEAN_SOURCE_ROOT)
        }
        summary["source_lean_count"] = len(expected_lean)
        summary["staged_lean_count"] = len(staged_lean)

        integrity = integrity_failures(
            root, stage, expected_lean, expected_truth, staged
        )
        if integrity:
            summary["failures"].extend(integrity)
            flush_log()
            raise PackagingError(summary["failures"])

        ok(
            f"production Lean inventory: "
            f"{len(staged_lean)}/{len(expected_lean)}"
        )

        staged_truth = sorted(
            r for r in staged if Path(r).name in MACHINE_TRUTH_NAMES
        )
        summary["machine_truth_anchors"] = staged_truth
        ok(
            "machine truth anchors complete"
            + (f" ({len(staged_truth)} files)" if staged_truth else "")
        )

        # ------------------------------------------------
        # 5. audit_meta
        # ------------------------------------------------
        all_entries = project_entries + runtime_entries
        summary["included_count"] = len(all_entries)
        summary["raw_bytes"] = sum(e["size"] for e in all_entries)

        generate_audit_meta(
            root, stage, all_entries, excluded_stats, pruned_trees, summary
        )
        if check_secrets:
            summary["secret_check"] = secret_check(stage)
            if summary["secret_check"]["status"] != "PASS":
                summary["failures"].append("bounded secret check failed; only relative paths/rule names were recorded")
                raise PackagingError(summary["failures"])

        # ------------------------------------------------
        # 6. MANIFEST（唯一性强制）
        # ------------------------------------------------
        entries = assemble_manifest(stage, project_entries, runtime_entries)

        dup_failures = check_manifest_unique(entries)
        if dup_failures:
            summary["failures"].extend(dup_failures)
            flush_log()
            raise PackagingError(summary["failures"])
        ok("manifest unique")

        # ------------------------------------------------
        # 7. 两遍 ZIP：pass-1 构建 + 全量复验
        # ------------------------------------------------
        cert1 = make_certification(
            summary, {"pending": True}
        )
        write_text(
            stage / META_DIR / "CERTIFICATION.json",
            json.dumps(cert1, ensure_ascii=False, indent=2) + "\n",
        )

        entries1 = entries + [
            {
                "path": CERT_REL,
                "size": (stage / META_DIR / "CERTIFICATION.json")
                .stat()
                .st_size,
                "sha256": sha256_file(stage / META_DIR / "CERTIFICATION.json"),
                "roles": ["AUDIT_METADATA"],
                "reason": "generated-by-package.py",
            }
        ]
        dup_failures = check_manifest_unique(entries1)
        if dup_failures:
            summary["failures"].extend(dup_failures)
            flush_log()
            raise PackagingError(summary["failures"])

        write_manifest_files(stage, entries1)
        build_zip(stage, tmp_zip)

        gate1 = verify_zip(tmp_zip, expect_snapshot)
        if gate1:
            summary["failures"].extend(gate1)
            flush_log()
            raise PackagingError(summary["failures"])

        ok("zip integrity")
        ok("zip manifest SHA256 verified")
        if expect_snapshot:
            ok("sqlite snapshot verified from zip")

        # ------------------------------------------------
        # 8. pass-2：以真实复验结果重建并二次复验（发布门）
        # ------------------------------------------------
        zip_gates = {
            "pending": False,
            "testzip": "passed",
            "member_hash_reverification": "passed",
            "manifest_sha256": "passed",
            "duplicate_path_check": "passed",
            "zip_path_uniqueness": "passed",
            "sqlite_from_zip_quick_check": (
                "passed" if expect_snapshot else "not-required"
            ),
        }
        cert2 = make_certification(summary, zip_gates)
        write_text(
            stage / META_DIR / "CERTIFICATION.json",
            json.dumps(cert2, ensure_ascii=False, indent=2) + "\n",
        )

        entries2 = entries + [
            {
                "path": CERT_REL,
                "size": (stage / META_DIR / "CERTIFICATION.json")
                .stat()
                .st_size,
                "sha256": sha256_file(stage / META_DIR / "CERTIFICATION.json"),
                "roles": ["AUDIT_METADATA"],
                "reason": "generated-by-package.py",
            }
        ]
        write_manifest_files(stage, entries2)
        build_zip(stage, tmp_zip)

        gate2 = verify_zip(tmp_zip, expect_snapshot)
        if gate2:
            summary["failures"].extend(gate2)
            flush_log()
            raise PackagingError(summary["failures"])

        # ------------------------------------------------
        # 9. 原子发布：只有全部通过才 replace 既有输出
        # ------------------------------------------------
        os.replace(tmp_zip, out)

        summary["zip_bytes"] = out.stat().st_size
        summary["PACKAGE_CERTIFIED"] = cert2["PACKAGE_CERTIFIED"]

        # ------------------------------------------------
        # 10. 自动清理：删除输出目录下历史旧 zip 包（保留当前包）
        # ------------------------------------------------
        deleted_old = cleanup_old_packages(
            out.parent,
            out,
            prefix=prefix,
            keep_old=keep_old,
        )
        summary["deleted_old_packages"] = [str(p.name) for p in deleted_old]

        flush_log()

        print()
        if mode == "strict":
            print("[OK] AUDIT_PACKAGE_CERTIFIED")
        else:
            print("[OK] AUDIT_PACKAGE_DIAGNOSTIC")
        print(f"     output: {out}")
        if deleted_old:
            for old_p in deleted_old:
                print(f"     cleaned old zip: {old_p.name}")
        print(f"     files:  {summary['included_count']}")
        print(f"     raw:    {summary['raw_bytes'] / 1e6:.1f} MB")
        print(f"     zip:    {summary['zip_bytes'] / 1e6:.1f} MB")
        print(
            f"     lean:   {summary['staged_lean_count']}"
            f"/{summary['source_lean_count']} staged/source"
        )
        if summary["sqlite_snapshot"].get("present"):
            print(
                f"     sqlite snapshot: "
                f"{summary['sqlite_snapshot']['bytes']} bytes"
            )
        print(f"     pruned trees: {len(pruned_trees)}")
        for rel, reason in sorted(pruned_trees):
            print(f"       - {rel} [{reason}]")

        return summary

    except PackagingError:
        flush_log()
        print("[FAIL] audit packaging aborted; existing output preserved")
        raise
    finally:
        tmp_zip.unlink(missing_ok=True)
        shutil.rmtree(stage, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="FinitePGroups audit snapshot packager"
    )
    parser.add_argument(
        "--diagnostic",
        action="store_true",
        help="diagnostic mode (never certifies)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="explicit strict mode (default)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="custom output zip file path (default: FinitePGroups_<timestamp>.zip in root)",
    )
    parser.add_argument(
        "--prefix",
        type=str,
        default=DEFAULT_PREFIX,
        help=f"output filename prefix (default: {DEFAULT_PREFIX})",
    )
    parser.add_argument(
        "--keep-old",
        action="store_true",
        help="do not delete old zip packages",
    )
    parser.add_argument(
        "--secret-check", action="store_true",
        help="fail closed on bounded staged-text token/private-key findings; never print matched bytes",
    )
    args = parser.parse_args()

    mode = "diagnostic" if args.diagnostic else "strict"
    root = Path(__file__).resolve().parent

    print(f"=== FinitePGroups audit snapshot packager v3 ({mode}) ===")

    try:
        run(
            root,
            mode=mode,
            out=args.out,
            prefix=args.prefix,
            keep_old=args.keep_old,
            check_secrets=args.secret_check,
        )
        return 0
    except PackagingError as exc:
        for item in exc.failures:
            print(f"       - {item}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
