#!/usr/bin/env python3
"""P0-B / M11 / M12 / M13 / M20 registry + literature ledger repairs.

B04: L2.17 split into printed-literal / corrected-triviality-iff / strong-equality-helper.
     Self-referential source=proof and CORRECTED_SOURCE_PROOF_FULL are removed.
M20: declaration names rebound to actual Lean FQDNs.
M11: L2.14 counting vs automorphism-kernel split; Berkovich DOI metadata fixed.
M12: L2.8 five-family summary restored (missing odd-p exp-p p^3 family; p=2 case).
M13: WEN1 input-reduction vs classification nodes separated; DOI updated.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REG = ROOT / "docs" / "registry"
THEOREMS = REG / "theorems.jsonl"
LIT = REG / "literature_ledger.jsonl"
NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rows.append(json.loads(line))
    return rows


def save_jsonl(path: Path, rows: list[dict], header: str = "") -> None:
    bak = path.with_suffix(path.suffix + ".bak_20260925")
    if not bak.exists():
        shutil.copy2(path, bak)
    lines = []
    if header:
        lines.append(header)
    for r in rows:
        lines.append(json.dumps(r, ensure_ascii=False, separators=(",", ":")))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def repair_theorems(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        tid = r.get("theorem_id", "")
        if tid == "THESIS-L2.17":
            # B04: do not let the candidate proof pay the corrected-full contract.
            r = dict(r)
            r["source_prop_decl"] = "FinitePGroups.Preliminaries.sourceL217CorrectedIff"
            r["proof_decl"] = "FinitePGroups.Preliminaries.lemma2_17_triviality_iff_of_hreg"
            r["proof_scope"] = "APPLICATION_DOMAIN"
            r["semantic_verdict"] = "CONDITIONAL_REDUCTION"
            r["proof_terminal_status"] = "CONDITIONAL_REDUCTION"
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-B04] 拆分合同：printed-literal=sourceL217Literal；"
                "corrected-triviality-iff=sourceL217CorrectedIff（finite/IsPGroup/IsRegular 域仍未全文支付）；"
                "strong-equality-helper=lemma2_17_corrected_equality_of_hreg（依赖 hreg:RegularPowerIdentity）。"
                " 不得再以 lemma2_17_corrected 自指 source 支付 CORRECTED_SOURCE_PROOF_FULL。"
                " IsRegular→RegularPowerIdentity 在论文域为假（T-029），禁止快捷修复。"
            )
            r["contract_split"] = {
                "printed_literal": "FinitePGroups.Preliminaries.sourceL217Literal",
                "corrected_triviality_iff": "FinitePGroups.Preliminaries.sourceL217CorrectedIff",
                "strong_equality_helper": "FinitePGroups.Preliminaries.lemma2_17_corrected_equality_of_hreg",
            }
            r["residual"] = (
                "sourceL217CorrectedIff 在 Finite/IsPGroup/IsRegular 适用域下的全文证明仍缺；"
                "当前仅 hreg 条件辅助定理。"
            )
        elif tid == "THESIS-D2.2":
            r = dict(r)
            # M20: actual production predicate lives in CyclicExtension.
            r["proof_decl"] = "FinitePGroups.CyclicExtension.IsExtension"
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M20] proof_decl 改绑 FinitePGroups.CyclicExtension.IsExtension"
                "（原 FinitePGroups.Preliminaries.Def22Production.IsExtension 不存在）。"
            )
        elif tid == "THESIS-L2.8":
            r = dict(r)
            # M20: isMetacyclic_subgroup has no Lemma28 namespace layer.
            r["source_prop_decl"] = "FinitePGroups.Preliminaries.isMetacyclic_subgroup"
            r["proof_decl"] = "FinitePGroups.Preliminaries.isMetacyclic_subgroup"
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M20/M12] source/proof 全名改绑 FinitePGroups.Preliminaries.isMetacyclic_subgroup；"
                "五族分类摘要漏项见文献卡 LIT-BLACKBURN-611。"
            )
        elif tid == "EXT-WEN1-TH11":
            r = dict(r)
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M13] 拆分 WEN1-input-reduction（sourceWen1Th11 已证输入化约简）"
                "与 WEN1-classification（真实 wen1Th11 分类接口仍 EXTERNAL_BLOCK）。"
                " 官方 DOI 10.12386/A2010sxxb0075；定理 11 全文条款待核，不得由输入约简关闭分类节点。"
            )
            r["nodes"] = {
                "input_reduction": {
                    "decl": "FinitePGroups.Preliminaries.sourceWen1Th11",
                    "status": "PROVED_INPUT_REDUCTION",
                },
                "classification": {
                    "decl": "FinitePGroups.Preliminaries.sourceWen1Th11_of_debt",
                    "status": "EXTERNAL_BLOCK",
                },
            }
        out.append(r)
    return out


def repair_literature(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        cid = r.get("claim_id", "")
        if cid == "LIT-BRYANT-KOVACS-AUT-KERNEL":
            r = dict(r)
            r["normalized_claim"] = (
                "Automorphism-kernel auxiliary (NOT Lemma 2.14 counting): "
                "for a finite p-group G, the kernel of Aut(G) -> Aut(G/Phi(G)) is a p-group. "
                "This is a separate route from the metacyclic subgroup counting congruence of Lemma 2.14 / book Thm 12.1.18."
            )
            r["difference_statement"] = (
                "M11 corrected: this card previously mis-attached the Aut-kernel claim to L2.14 counting. "
                "Counting congruence and automorphism-kernel are different theorems; no equivalence edge is authorized."
            )
            r["project_targets"] = ["THESIS-L2.14-AUT-KERNEL-AUX"]
            r["next_action"] = "REVALIDATE_AS_SEPARATE_AUX_ROUTE"
            r["closest_sources"] = [
                {
                    "key": "Berkovich1968",
                    "title": "On p-groups of finite order",
                    "journal": "Siberian Mathematical Journal",
                    "volume": "9",
                    "pages": "963-978",
                    "year": 1968,
                    "doi": "10.1007/BF02196448",
                    "note": "M11 DOI/title/page metadata corrected from official record; theorem body not independently read this cycle.",
                }
            ]
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M11] 拆分计数路线与 Aut-kernel 辅助路线；"
                "Berkovich DOI 10.1007/BF02196448 对应 On p-groups of finite order, Siberian Math. J. 9, 963-978 (1968)。"
            )
            r["literature_status"] = "ADJACENT_AUX_REVALIDATE"
        elif cid == "LIT-BLACKBURN-611-INNER-METACYCLIC":
            r = dict(r)
            r["normalized_claim"] = (
                "Classification of inner metacyclic p-groups (non-metacyclic p-groups all of whose proper subgroups are metacyclic), "
                "five families as printed in the project source transcription: "
                "(1) elementary abelian of order p^3 for any prime p (including p=2); "
                "(2) for odd p, the non-abelian group of order p^3 and exponent p; "
                "(3) one of two groups of order 16 (Q_8 x C_2 or Q_8 * C_4) for p=2; "
                "(4) the modular p-group of order p^3 for odd p (and the modular group of order 2^n as applicable); "
                "(5) the remaining metacyclic non-metacyclic-boundary families as in the source list."
            )
            r["parameter_map"] = {
                "family_1": "p any prime, elementary abelian order p^3 (p=2 included)",
                "family_2": "p odd, non-abelian order p^3 exponent p",
                "family_3": "p=2, order 16 families",
                "family_4": "p odd modular p-group order p^3",
                "family_5": "remaining source-listed families",
            }
            r["difference_statement"] = (
                "M12 corrected: previous card omitted the odd-p non-abelian exponent-p p^3 family "
                "and incorrectly restricted elementary abelian p^3 to odd p. "
                "EXACT_MATCH is withdrawn until every family is restored. "
                "p=3 presentation symbol differences between paper and textbook are frozen as two literal versions."
            )
            r["literature_status"] = "PARTIAL_CLASSIFICATION_SUMMARY"
            r["next_action"] = "CASE_LEDGER_REBUILD_THEN_SOURCE_INTAKE"
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M12] 五族分类摘要补齐漏项；不再声称 EXACT_MATCH/零差异。"
            )
        elif cid == "TBD-WEN1-TH11-2010":
            r = dict(r)
            r["normalized_claim"] = (
                "WEN1-classification node (separate from proved input reduction): "
                "Theorem 11 of 李立莉、曲海鹏、陈贵云 (2010), 内交换 p-群的中心扩张(I), "
                "Acta Mathematica Sinica 53(4), 675-684, DOI 10.12386/A2010sxxb0075 — "
                "classification of central p-power extensions of inner-abelian p-groups. "
                "Full theorem text not independently verified this cycle."
            )
            r["next_action"] = "FULLTEXT_CLAUSE_CHECK_THEN_SOURCE_INTAKE"
            r["difference_statement"] = (
                "M13: sourceWen1Th11 only pays the input reduction (central normal p-subgroup + "
                "inner-abelian quotient). It does NOT pay the full classification. "
                "Metadata (authors/volume/pages/DOI) is verified; clause-level fulltext is not."
            )
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M13] DOI 更新为 10.12386/A2010sxxb0075；"
                "输入化约简与分类节点分列。"
            )
        elif cid == "LIT-XU-QU-623-UNITS-SYLLOW":
            r = dict(r)
            r["next_action"] = "REVALIDATE_AGAINST_LEMMA219"
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M14] Lemma219 已有奇素数单位群结构重建；"
                "旧 PDF_INTAKE 机械路线暂停，先与登记状态对账。"
            )
        elif cid == "LIT-XU-QU-PGROUP-METABELIAN-COLLECTION":
            r = dict(r)
            r["next_action"] = "REVALIDATE_AGAINST_XU218STEPANTIDIAG"
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M14] Xu218StepAntidiag 已有收集公式重建；旧外部检索卡对账后再决定是否派工。"
            )
        elif cid == "LIT-ZHANG-AN-213-CYCLIC-EXT":
            r = dict(r)
            r["next_action"] = "REVALIDATE_AGAINST_CYCLICEXTABSTRACT"
            r["notes"] = (
                str(r.get("notes") or "")
                + f" | [{NOW} AUDIT-M14] CyclicExtAbstract 已有一般构造与表现结果；"
                "PRIMARY 标签本轮未独立核读原书页，保持证据边界。"
            )
        out.append(r)
    return out


def main() -> int:
    th = load_jsonl(THEOREMS)
    th2 = repair_theorems(th)
    save_jsonl(THEOREMS, th2)
    print(f"theorems.jsonl: {len(th)} -> {len(th2)} rows")

    lit = load_jsonl(LIT)
    lit2 = repair_literature(lit)
    save_jsonl(LIT, lit2)
    print(f"literature_ledger.jsonl: {len(lit)} -> {len(lit2)} rows")

    # Sanity: L2.17 must no longer be CORRECTED_SOURCE_PROOF_FULL with self-ref.
    for r in th2:
        if r.get("theorem_id") == "THESIS-L2.17":
            assert r["proof_terminal_status"] != "CORRECTED_SOURCE_PROOF_FULL", r["proof_terminal_status"]
            assert r["source_prop_decl"] != r["proof_decl"], "still self-referential"
            print("L2.17 status:", r["proof_terminal_status"])
            print("L2.17 source:", r["source_prop_decl"])
            print("L2.17 proof:", r["proof_decl"])
        if r.get("theorem_id") == "THESIS-D2.2":
            assert "CyclicExtension.IsExtension" in r["proof_decl"]
            print("D2.2 proof:", r["proof_decl"])
        if r.get("theorem_id") == "THESIS-L2.8":
            assert "Lemma28.isMetacyclic_subgroup" not in r["source_prop_decl"]
            print("L2.8 source:", r["source_prop_decl"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
