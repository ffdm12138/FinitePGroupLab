#!/usr/bin/env python3
"""Validate and render the open-problem proposal catalog. Never touch runtime."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "docs/research/open-problem-workcards-20261106.json"
OUTPUT = ROOT / "docs/reference/open-problem-task-pool.md"


def load_validated():
    data = json.loads(INPUT.read_text(encoding="utf-8"))
    rows = data.get("tasks")
    assert data.get("schema") == "FPG_OPEN_PROBLEM_WORKCARD_PROPOSALS_V1"
    assert isinstance(rows, list) and len(rows) == data.get("count")
    assert data.get("status") == "PROPOSAL_ONLY_NOT_ADMITTED"
    assert data.get("dispatch_max_children") == 10
    assert data.get("lake_max_simultaneous") == 1
    ids = set()
    for row in rows:
        ident = row.get("task_id", "")
        assert re.fullmatch(r"FR26-[A-Z0-9-]+", ident) and ident not in ids
        ids.add(ident)
        assert row.get("activation") == "PROPOSED_NOT_ADMITTED"
        assert row.get("main_admission_required") is True
        assert isinstance(row.get("depends_on"), list)
        for key in ("frontier", "kind", "priority", "goal", "acceptance", "write_scope"):
            assert isinstance(row.get(key), str) and row[key].strip(), (ident, key)
    edges = {r["task_id"]: r["depends_on"] for r in rows}
    for name, deps in edges.items():
        assert len(deps) == len(set(deps))
        assert name not in deps and set(deps) <= ids
    visited = {}
    def dfs(name):
        assert visited.get(name) != 1, "Cycle: " + name
        if visited.get(name) == 2:
            return
        visited[name] = 1
        for dep in edges[name]:
            dfs(dep)
        visited[name] = 2
    for ident in ids:
        dfs(ident)
    counts = Counter(x["frontier"] for x in rows)
    expected = {key: {"cards": count, "initial":sum(r["frontier"] == key and not r["depends_on"] for r in rows)} for key, count in counts.items()}
    assert expected == data.get("stats"), "Stats differ from live task rows"
    return data


def esc(value):
    return str(value).replace("|", "/").replace("\n", " ")


def render(data):
    rows = data["tasks"]
    lines = [
        "# 有限 p 群公开问题｜研究提议任务池（自动生成）", "",
        "> **全部属于 PROPOSED_NOT_ADMITTED；本清单不是正式 READY 或第二个调度器。**",
        "> 当前仓库的新研究开关若仍为 false，必须先通过正规政策迁移才能做研究证明派工。",
        "> 任何建卡、0 前置或有空闲并发槽，都不能视为 agent 已真实启动。", "",
        "详情：[公开问题目录](../research/open-problem-frontier-20261106.md) · [Lean 可信依赖](../design-docs/kernel-trust-and-open-problem-graph.md) · [ExecPlan](../exec-plans/active/2026-11-06-open-problem-frontier-thunder.md)。",
        "",
        "## 任务分类统计", "",
        "| 主题 | 提议数 | 本池无前置 | 当前合法 READY |",
        "|---|---:|---:|---|",
    ]
    for theme, stat in data["stats"].items():
        lines.append(f"| {theme} | {stat['cards']} | {stat['initial']} | 未准入，不能声称 READY |")
    lines.extend([f"| **合计** | **{len(rows)}** | **{sum(not r['depends_on'] for r in rows)}** | **必须由 Main 当场核定** |", "",
                  "每张卡的证明依赖必须链接到锁版 mathlib 中实际检查的声明，或本仓有 Lean 内核证明链的具体定理。",
                  "Main 按数学价值、当前准入、读写互斥、依赖和真正宿主能力动态挑选 0–10 个平级子代理；",
                  "绝不按角色固定三路，单路 Lake 仅由 Main Build Broker 使用。", ""])
    by_topic = {}
    for row in rows:
        by_topic.setdefault(row["frontier"], []).append(row)
    for topic, group in by_topic.items():
        lines.extend([f"## {topic}：{len(group)} 张提议", "",
                      "| 提议 ID | 具体工作 | 验收内容 | 提议池内前置 |",
                      "|---|---|---|---|"])
        for row in group:
            deps = ", ".join(row["depends_on"]) if row["depends_on"] else "无（不是 READY）"
            lines.append("| " + " | ".join([esc(row["task_id"]), esc(row["goal"]), esc(row["acceptance"]), esc(deps)]) + " |")
        lines.append("")
    lines.extend(["## 真正成为合法任务前", "",
                  "1. 复核公开问题的一手来源、现有解答、发布日期、完整命题、反例。",
                  "2. 完成 Lean/mathlib 当前签名、完整依赖闭包与无额外数学公理审计。",
                  "3. 通过项目现有正规政策门和 Main 事务建立唯一任务 ID、前置及独占写集合。",
                  "4. 领取真实 run/lease；有真实宿主子代理才计入 10 的上限；Lake 全局只有 1 路。",
                  "5. 按实际证明内容、运行证据及语义审核给状态，永远不以 DONE 数代替数学接受。",
                  "", "这份自动生成视图不会在后台启动任何任务或模型。", ""])
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser()
    options = p.add_mutually_exclusive_group(required=True)
    options.add_argument("--write", action="store_true")
    options.add_argument("--check", action="store_true")
    args = p.parse_args()
    try:
        data = load_validated()
        out = render(data)
        if args.write:
            OUTPUT.write_text(out, encoding="utf-8")
            print(f"OPEN_WORKCARDS=WRITTEN CARDS={data['count']} NOT_ADMITTED=ALL")
            return 0
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != out:
            print("OPEN_WORKCARDS=STALE", file=sys.stderr)
            return 1
        print(f"OPEN_WORKCARDS=PASS CARDS={data['count']} DAG=ACYCLIC NOT_ADMITTED=ALL")
        return 0
    except (AssertionError, ValueError, KeyError, TypeError) as ex:
        print(f"OPEN_WORKCARDS=INVALID {ex}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
