#!/usr/bin/env python3
"""Read-only, byte-bound asset migration checks and existing-index enrichment.

No installation, ledger mutation, Lean invocation, certification, or deletion.
Only Main may install an independently reviewed candidate plan.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

SOURCE_SPECS = (
    ("LIT-PROGRAM-LF00", "work/program/LF00/LF00-SOURCE/cepulic-2006-glasnik.pdf",
     "ARCHIVED_PUBLISHED_PDF", "Glasnik Mat. 41(61) (2006), 275–282; Theorem 2.10, p.278"),
    ("LIT-PROGRAM-LF00", "work/program/LF00/LF00-SOURCE/handoff.md",
     "HISTORICAL_SOURCE_AND_PROOF_RECORD", "Source task handoff; historical claims retained, not recertified"),
    ("LIT-PROGRAM-LF01", "work/program/LF01/LF01-SOURCE/berkovich2006.pdf",
     "ARCHIVED_PUBLISHED_PDF", "Glasnik Mat. 41(61) (2006), 239–258; Theorem 2 / Remark 3 / Corollary 4; proof p.245"),
    ("LIT-PROGRAM-LF01", "work/program/LF01/LF01-SOURCE/handoff.md",
     "HISTORICAL_SOURCE_AND_PROOF_RECORD", "Body theorem and abstract-error distinction; historical record"),
    ("LIT-PROGRAM-LF02", "work/program/LF02/LF02-SOURCE/aiech2022.pdf",
     "ARCHIVED_ARXIV_PDF", "arXiv:2204.05497v1, 12 April 2022; Definition 1.1 / Theorem 1.3 / pp.4–5"),
    ("LIT-PROGRAM-LF02", "work/program/LF02/LF02-SOURCE/handoff.md",
     "HISTORICAL_SOURCE_RECORD_WITH_KNOWN_TEXT_ERROR", "The old 'order 8, class 3' phrase is not adopted as a mathematical fact"),
    ("LIT-PROGRAM-LF03", "work/program/LF03/LF03-SOURCE/bianchi2022.pdf",
     "ARCHIVED_PUBLISHED_PDF", "DOI10.1515/jgth-2022-0103; Theorem 1.2, p.2; project scope is odd primes"),
    ("LIT-PROGRAM-LF03", "work/program/LF03/LF03-SOURCE/handoff.md",
     "HISTORICAL_SOURCE_AND_PROOF_RECORD", "Maximal cyclic vs cyclic maximal; positive-type and lower-bound boundaries"),
    ("EXT-WEN1-TH11", "work/session/audit-repair-20261009/external/wen1.pdf",
     "HISTORICAL_WEN1_PDF_CANDIDATE_IDENTITY_UNREVALIDATED", "Existing later PDF; filename/hash alone does not discharge Wen1 classification"),
)
SOURCE_FILES = tuple(s[1] for s in SOURCE_SPECS)

NATURAL_DOCUMENT_PATHS = ('work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P02_BLOCK_BOUND_MAIN_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P02_F2G_MAIN_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P02_LARGE_CENTRE_MAIN_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P02_ROTATION_ROOT_MAIN_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P02_UH2_MAIN_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P05_UNIQUE_RANK2_EXCLUSION_MAIN_PREBODY_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p05-hyperplane-lean-main/INDEPENDENT_REVIEW_PHASE2_01/PHASE1_COMPLETE_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261108-R4/p02-original-r3-independent-review/COMPLETE_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/p02-original-r3-independent-review/FROZEN_NATURAL_20261112T042751Z/files/COMPLETE_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/p02-universal-inner-branch-review/NATURAL_RECONSTRUCTION_V1.md', 'work/session/FRONTIER-20261108-R4/p02-wider-selfcentral-descent-independent-review/FROZEN_NATURAL_01/files/COMPLETE_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/p02-wider-selfcentral-descent-independent-review/FROZEN_NATURAL_01/files/T0_COMPLETE_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/p02-wider-selfcentral-descent-independent-review/FROZEN_NATURAL_01/files/T1_NATURAL_RECONSTRUCTION_AND_RESIDUAL_GAP_01.md', 'work/session/FRONTIER-20261108-R4/p02-wider-selfcentral-descent-independent-review/NATURAL_WORK_01/COMPLETE_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/p02-wider-selfcentral-descent-independent-review/NATURAL_WORK_01/T0_COMPLETE_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261108-R4/p02-wider-selfcentral-descent-independent-review/NATURAL_WORK_01/T1_NATURAL_RECONSTRUCTION_AND_RESIDUAL_GAP_01.md', 'work/session/FRONTIER-20261108-R4/p05-himage5-independent-review/COMPLETE_NATURAL_RECONSTRUCTION.md', 'work/session/FRONTIER-20261108-R4/p05-himage5-independent-review/FROZEN-NATURAL-20261111T203341Z/COMPLETE_NATURAL_RECONSTRUCTION.md', 'work/session/FRONTIER-20261108-R4/p05-hyperplane-independent-review-r5/PHASE1_COMPLETE_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261108-R4/p05-hyperplane-rank-lean-r5/NATURAL_PROOF_AND_SEMANTIC_MAP_01.md', 'work/session/FRONTIER-20261108-R4/p05-image4-complete-independent-review-r5/NATURAL_ACT_09_D3_AND_ALL_D_COMPLETE_NATURAL_PROOFS.md', 'work/session/FRONTIER-20261108-R4/p05-p07-alternating-pairing-group-realization-semantic-audit/R4C_20261111/STAGE_A_INDEPENDENT_NATURAL_RECONSTRUCTION.md', 'work/session/FRONTIER-20261108-R4/p05-p07-alternating-pairing-group-realization-structure/U13_NATURAL_PROOF114_PART1.md', 'work/session/FRONTIER-20261108-R4/p05-p07-alternating-pairing-group-realization-structure/U13_NATURAL_PROOF114_PART2.md', 'work/session/FRONTIER-20261108-R4/p05-p07-alternating-pairing-group-realization-structure/U13_NATURAL_PROOF114_PART3.md', 'work/session/FRONTIER-20261108-R4/p05-p07-alternating-pairing-group-realization-structure/U13_NATURAL_PROOF114_PART3A.md', 'work/session/FRONTIER-20261108-R4/p05-p07-binary-six-dimension-hyperplane-radical-semantic-audit/U12_STAGE_A_NATURAL_RECONSTRUCTION113.md', 'work/session/FRONTIER-20261108-R4/p05-p07-class2-w-exponent-propagation-semantic-audit/R4B_STAGE_A_NATURAL_RECONSTRUCTION109.md', 'work/session/FRONTIER-20261108-R4/p05-p07-class2-w-exponent-propagation-semantic-audit/R4B_STAGE_A_NATURAL_RECONSTRUCTION109_PART01.md', 'work/session/FRONTIER-20261108-R4/p05-p07-class2-w-exponent-propagation-semantic-audit/R4B_STAGE_A_NATURAL_RECONSTRUCTION109_PART02.md', 'work/session/FRONTIER-20261108-R4/p05-p07-class2-w-exponent-propagation-semantic-audit/R4B_STAGE_A_NATURAL_RECONSTRUCTION109_PART03.md', 'work/session/FRONTIER-20261108-R4/p05-p07-class2-w-exponent-propagation-semantic-audit/R4B_STAGE_A_NATURAL_RECONSTRUCTION109_PART03B.md', 'work/session/FRONTIER-20261108-R4/p05-p07-class2-w-exponent-propagation-structure/U5_U8_NATURAL_RECONSTRUCTION106.md', 'work/session/FRONTIER-20261108-R4/p05-p07-hom-exponent-sharp-boundary-semantic-audit/R4B_U9_STAGE_A_NATURAL_RECONSTRUCTION110.md', 'work/session/FRONTIER-20261108-R4/p05-p07-hyperplane-maximum-kernel-reduction-semantic-audit/R4B_U10_NATURAL_RECONSTRUCTION111.md', 'work/session/FRONTIER-20261108-R4/p05-p07-hyperplane-maximum-kernel-reduction-structure/U10_NATURAL_RECONSTRUCTION111.md', 'work/session/FRONTIER-20261108-R4/p05-p07-odd-dimension-hyperplane-radical-semantic-audit/U11_STAGE_A_NATURAL_RECONSTRUCTION112.md', 'work/session/FRONTIER-20261113-R6/p02-abelian-hom-semantics/STAGE1_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p02-abelian-p-hom/NATURAL_PROOF_AND_SEMANTIC_PLAN_01.md', 'work/session/FRONTIER-20261113-R6/p02-actual-kernel-semantics/SOURCE_ONLY_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p02-derivation-inner-h1-semantics/NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p02-derivation-inner-h1/NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-fixed-embedding-semantics/NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p02-h1-cokernel-m2/NATURAL_PROOF_AND_API_PLAN_01.md', 'work/session/FRONTIER-20261113-R6/p02-h1-cokernel-semantics/STAGE1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-h1zero-semantics/SOURCE_FIRST_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-m1-subgroup-semantics/NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-m1-subgroup/M1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-native-inflation-semantics/NATURAL_RECONSTRUCTION_STAGE1_01.md', 'work/session/FRONTIER-20261113-R6/p02-native-inflation/NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-omega-transport-semantics/STAGE1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-regular-outer-semantics/STAGE1_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p02-regular-semantics/SOURCE_ONLY_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p02-special-abelian-h1zero-semantics/STAGE1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p02-special-abelian-h1zero/DEPENDENCY_BINDING_02/files/055_NATURAL_PROOF_AND_API_PLAN_01.md', 'work/session/FRONTIER-20261113-R6/p02-special-abelian-h1zero/NATURAL_PROOF_AND_API_PLAN_01.md', 'work/session/FRONTIER-20261113-R6/p02-t0-original-assembly/NATURAL_PROOF_AND_API_PLAN_01.md', 'work/session/FRONTIER-20261113-R6/p02-t0-original-semantics/STAGE1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p05-complementary-rank-semantics/NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p05-complementary-rank-semantics/R7_PHASE1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p05-complementary-rank/NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p05-covector-fibres-semantics/STAGE1_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p05-covector-fibres/NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p05-projection-semantics/STAGE1_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p05-pure-support-semantics/NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p05-pure-support-semantics/R7_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p05-pure-support/NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p05-s11-review/S11_NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p05-s12-review/NATURAL_RECONSTRUCTION_01.md', 'work/session/FRONTIER-20261113-R6/p05-scalar-radical-semantics/STAGE1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p05-w5-b0-semantics/STAGE1_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261113-R6/p05-w5-b0/NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261114-R7/p05-arbitrary-domain-c3-review/C3_NATURAL_PROOF_01.md', 'work/session/FRONTIER-20261114-R7/p05-u4-pencil-review/U4_PHASE1_NATURAL_PROOF_01.md')
PDF_DOCUMENT_PATHS = ('work/history/retired-tmp-20261201/pdfs/finite_p_groups_human_check.pdf', 'work/program/LF00/LF00-SOURCE/cepulic-2006-glasnik.pdf', 'work/program/LF01/LF01-SOURCE/berkovich2006.pdf', 'work/program/LF02/LF02-SOURCE/aiech2022.pdf', 'work/program/LF03/LF03-SOURCE/bianchi2022.pdf', 'work/program/LF05/LF05-SOURCE/komma2024.pdf', 'work/program/LF06/LF06-SOURCE/eberhard2025.pdf', 'work/program/LF07/LF07-SOURCE/eberhard2025.pdf', 'work/program/LF08/LF08-SOURCE/aiech2022.pdf', 'work/program/LF09/LF09-SOURCE/aiech2022.pdf', 'work/program/LF10/LF10-SOURCE/singh2025.pdf', 'work/program/LF11/LF11-SOURCE/moravec2023.pdf', 'work/program/LF12/LF12-SOURCE/vaughan_lee2026.pdf', 'work/program/LF13/LF13-SOURCE/vaughan_lee2026.pdf', 'work/program/LF14/LF14-SOURCE/duan2026.pdf', 'work/session/FRONTIER-20261106-R1/main-source/antony_thomas_2005_11513_v2.pdf', 'work/session/FRONTIER-20261106-R1/main-source/komma_thomas_2112_01024_v1.pdf', 'work/session/FRONTIER-20261106-R1/main-source/vaughanlee_2607_21041.pdf', 'work/session/FRONTIER-20261106-R1/p01-source/sources/eberhard_sabatini_2025_published.pdf', 'work/session/FRONTIER-20261106-R1/p01-source/sources/kourovka_20261102.pdf', 'work/session/FRONTIER-20261106-R1/p01-source/sources/lisi_sabatini_v4.pdf', 'work/session/FRONTIER-20261106-R1/p02-source/sources/abdollahi-0608581v1.pdf', 'work/session/FRONTIER-20261106-R1/p02-source/sources/kourovka-20261102.pdf', 'work/session/FRONTIER-20261106-R1/p02-source/sources/singh-sharma-2406.10623v1.pdf', 'work/session/FRONTIER-20261106-R1/p02-source/sources/singh-sharma-2503.00954v1.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/mann1990-primary01/mann1990-extreme-elements.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/primary-source-refresh20261109/kourovka21-nov2026-updates.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/primary-source-refresh20261109/kourovka21-nov2026.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/s24-s28-primary-central-product02/ghoraishi-2014-central-product.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/s24-s28-primary-central-product02/jamali-viseh-2013-central-product.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/s27-s28-primary-sources01/guerboussa-daoud-1212.6067.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/s27-s28-primary-sources01/reimers-tappe-1975.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/source-scout/central-capability/heineken-nikolova-1996.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/source-scout/central-capability/llosa-pallier-tessera-2008.01211v3.pdf', 'work/session/FRONTIER-20261108-R4/main-resume01/source-scout/skutin-2606.13423v2.pdf', 'work/session/FRONTIER-20261108-R4/multi-open-wreath-scout/primary-sources/abdollahi-rahmani-2021-01.pdf', 'work/session/FRONTIER-20261108-R4/multi-open-wreath-scout/primary-sources/cutolo-2006-01.pdf', 'work/session/FRONTIER-20261108-R4/multi-open-wreath-scout/primary-sources/kourovka-v50-01.pdf', 'work/session/FRONTIER-20261108-R4/multi-open-wreath-scout/primary-sources/skutin-current-v2-03.pdf', 'work/session/FRONTIER-20261108-R4/p01-binary-c4-affine-cover/literature-update-20261109-01/eberhard-sabatini-2502.05821v2.pdf', 'work/session/FRONTIER-20261108-R4/p01-ce2-fiber-product-challenge/primary-sources/bfm2008.pdf', 'work/session/FRONTIER-20261108-R4/p01-ce2-fiber-product-challenge/primary-sources/gurevich-hadani2009.pdf', 'work/session/FRONTIER-20261108-R4/p01-ce2-fiber-product-challenge/primary-sources/obrien-voll2013.pdf', 'work/session/FRONTIER-20261108-R4/p01-ce2-quotient-product/primary-bfm2008/blyth-fumagalli-morigi-0810.4620.pdf', 'work/session/FRONTIER-20261108-R4/p01-ce2-quotient-product/supplemental-primary-central-covers-01/brown-johnson-robertson-1987.pdf', 'work/session/FRONTIER-20261108-R4/p01-central-extension-obstruction/primary-scoppola2016/scoppola2016-small-breadth-original.pdf', 'work/session/FRONTIER-20261108-R4/p01-central-extension-obstruction/source-bfm-0810.4620v1/0810.4620v1.pdf', 'work/session/FRONTIER-20261108-R4/p01-central-kernel-minimal-derived/primary-teague1974/on-the-engel-margin-1974.pdf', 'work/session/FRONTIER-20261108-R4/p01-derived-depth-central-cover/literature-check-20261109-01/lisi-sabatini-2203.12021v4.pdf', 'work/session/FRONTIER-20261108-R4/p01-derived-depth-central-cover/literature-check-20261109-01/sabatini-2107.13506v2.pdf', 'work/session/FRONTIER-20261108-R4/p01-finite-stem-cover-ce2-semantic-audit/post-done-same-breadth-chain-challenge01/skutin-1804.01745v1.pdf', 'work/session/FRONTIER-20261108-R4/p02-quotient-torsion-defect-scout/primary-sources-01/abdollahi-ghoraishi-2011-v1.pdf', 'work/session/FRONTIER-20261108-R4/p02-xu-preprint-audit/source/arxiv_2512.20048v1.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-centralizer-class-growth/maximum-preserving-api-proposal01/gavioli-mann-monti-1809.04308v2.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-centralizer-class-growth/primary-skutin2018/skutin-1804.01745v1.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-centralizer-lifting-defect/primary-maximal-class03/jaikin-newman-obrien-maximal-classes.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-centralizer-lifting-defect/primary-maximal-class03/macdonald1983-unique-maximal-classes.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-gamma-order-triangular-descent/s18-primary-comparison-sources01/gavioli-mann-monti2021.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-gamma-order-triangular-descent/s18-primary-comparison-sources01/lewis-mcculloch2025v2.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-maximal-centralizer-quotient/primary-mann1990/mann-1990-extreme-elements.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-maximal-centralizer-quotient/primary-mann2006/mann-2006-publisher.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-maximal-centralizer-quotient/primary-mann2008-postseal06/mann2008-primary.pdf', 'work/session/FRONTIER-20261108-R4/p05-p07-maximum-preserving-epimorphism/prior-mann-centralizer-equality02/mann-2008-original.pdf', 'work/session/FRONTIER-20261108-R4/p07-heisenberg-abundance-challenge/primary-sources/eick-newman-obrien2006.pdf', 'work/session/FRONTIER-20261108-R4/p07-heisenberg-abundance-challenge/primary-sources/fulman-guralnick2021.pdf', 'work/session/FRONTIER-20261108-R4/p07-heisenberg-abundance-challenge/primary-sources/pellegrini2008.pdf', 'work/session/audit-repair-20261009/external/wen1.pdf', 'work/thesis-latex/main.pdf', 'work/thesis-latex/status-2026-08-19/main.pdf')
APPENDIX_MANIFEST = 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/EXACT_APPENDIX_BINDING_01.json'
APPENDIX_MANIFEST_SHA256 = 'db911f93baad35050b3924ba61e8572bf004eef9a2597acb50d3dd9dc40cfb04'
APPENDIX_BOUND_PATHS = ('work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P02_NONCYCLIC_WHOLE_CENTRE_MAIN_HAND_ACCEPTANCE_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/P02_ORIGINAL_SELF0_AND_WHOLE_CYCLIC_MAIN_HAND_ACCEPTANCE_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-noncyclic-centre-main/COMPLETE_NONCYCLIC_WHOLE_CENTRE_MAIN_HAND_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-noncyclic-centre-main/MAIN_AUTHOR_RESPONSE_ADDENDUM_INFLATION_02.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-noncyclic-centre-main/MAIN_AUTHOR_RESPONSE_TO_NONCYCLIC_REVIEW_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/Q8_actual_author_response__AUTHOR_RESPONSE_REC1.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/binary_primary_0__COMPLETE_HAND_PROOF_V1.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/binary_primary_1__COMPLETE_HAND_PROOF_V1.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/binary_primary_2__RANK_TWO_COMPLETE_HAND_PROOF_V1.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/binary_primary_3__COMPLETE_HAND_PROOF_V1.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/binary_primary_4__VISIBLE_INVOLUTION_DIRECT_FACTOR_FRATTINI_MAIN_HAND_CANDIDATE_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/binary_primary_5__THIRD_ABELIAN_FACTOR_EXCLUSION_MAIN_HAND_CANDIDATE_01.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/original_Q8_theorems_counterexample__Q8_COUNTEREXAMPLE_PROOF.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/BINARY_PRIMARY_AND_OLD_DEFECT_COPIES_03/original_Xu_defect_ledger__DEPENDENCY_REPAIR_LEDGER.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/STRICT_TRANSITIVE_PARENT_COPIES_02/T0_all_centre_original_proof__COMPLETE_ZERO_UPPER_ABELIAN_OUTER_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/STRICT_TRANSITIVE_PARENT_COPIES_02/full_inner_proof__EXACT_INNER_REALIZER_CRITERION_AND_64_WITNESS.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/STRICT_TRANSITIVE_PARENT_COPIES_02/rank_two_class_three_addendum__CLASS_THREE_AND_REVIEW_SCOPE_ADDENDUM.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/STRICT_TRANSITIVE_PARENT_COPIES_02/rank_two_complete_proof__COMPLETE_RANK_TWO_HAND_PROOF.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/STRICT_TRANSITIVE_PARENT_COPIES_02/universal_higher_rank_proof__UNIVERSAL_HIGHER_RANK_BRANCH_HAND_PROOF.md', 'work/session/FRONTIER-20261108-R4/main-resume-20261112-r5/p02-whole-domain-synthesis-source/STRICT_TRANSITIVE_PARENT_COPIES_02/universal_scope_note__D_OVER_W_SPLITTING_SCOPE_NOTE.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/CARRY_PERMUTATION_AND_RELATIVE_TRACE_HAND_PROOF_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_01/parents/binary_abelian_review__COMPLETE_POSTNATURAL_INDEPENDENT_REVIEW.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/files/COMPLETE_K1_CYCLIC_INDEX_TWO_ROTATION_ROOT_HAND_03.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/files/COMPLETE_SUCCESSOR_WHOLE_CYCLIC_CENTRE_ASSEMBLY_HAND_04.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/parents/F2G__COMPLETE_CENTRE_ORDER_TWO_Q_ACTION_REPAIR_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/parents/M1__COMPLETE_FIXED_SPACE_INEQUALITY_AND_HIGH_CENTRE_OUTER_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/parents/R0__COMPLETE_COMPLEMENTARY_R0_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/parents/UH2__COMPLETE_UNIVERSAL_UPPER_H2_AND_PRIMARY_LIFT_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/parents/block__COMPLETE_BLOCK_BOUND_AND_BINARY_QUOTIENT_CONSUMER_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/parents/large_centre__COMPLETE_SHORTER_LARGER_CENTRE_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_FROZEN_WHOLE_CYCLIC_MAIN_CP2_03/parents/paid_A_E__ODD_PRIME_H1_OUTER_AUTOMORPHISM_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_PHASE3_SCOPED_AUTHOR_RESPONSE_01/COMPLETE_PHASE3_FINAL_ORIGINAL_SELF0_AND_WHOLE_RESPONSE_03.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_PHASE3_SCOPED_AUTHOR_RESPONSE_01/COMPLETE_PHASE3_LARGE_AND_ENDPOINT_AUTHOR_RESPONSE_02.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_PHASE3_SCOPED_AUTHOR_RESPONSE_01/COMPLETE_PHASE3_UH2_F2G_BLOCK_AUTHOR_RESPONSE_01.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/R5_SUCCESSOR_R3_AUTHOR_RESPONSE/COMPLETE_SUCCESSOR_AUTHOR_RESPONSE_AR01_AR08_01.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/REC1_R3_CYCLIC_CENTRALIZER_BRANCH/FROZEN_R3_CYCLIC_CENTRALIZER_01/COMPLETE_CYCLIC_CENTRALIZER_AND_SMALLER_SPECIAL_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/REC1_R3_CYCLIC_CENTRALIZER_BRANCH/FROZEN_R3_FULL_INNER_RANK_TWO_01/COMPLETE_FULL_INNER_AND_RANK_TWO_R3_REPAIR_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/REC1_R3_RESIDUAL_OLD_ASSEMBLY_AUDIT/FROZEN_ODD_LARGER_CENTRE_AND_K1_REDUCTION_01/COMPLETE_ODD_LARGER_CENTRE_AND_K1_REDUCTION_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/REC1_R3_RESIDUAL_OLD_ASSEMBLY_AUDIT/FROZEN_ORIGINAL_R3_COMBINED_01/COMPLETE_ORIGINAL_R3_ASSEMBLY_AND_DEPENDENCIES_V1.md', 'work/session/FRONTIER-20261108-R4/p02-h1-original-branch/REC1_R3_RESIDUAL_OLD_ASSEMBLY_AUDIT/FROZEN_R3_CYCLIC_MAXIMAL_ENDPOINT_01/COMPLETE_R3_CYCLIC_MAXIMAL_OUTER_INVOLUTION_HAND_V1.md', 'work/session/FRONTIER-20261108-R4/p02-noncyclic-independent-review-r5/FINAL_NONCYCLIC_INDEPENDENT_HAND_CLOSURE_01.md', 'work/session/FRONTIER-20261108-R4/p02-whole-cyclic-independent-review-r5/FINAL_ASSUMPTION_AND_SCOPE_DELTA_01.md', 'work/session/FRONTIER-20261108-R4/p02-whole-cyclic-independent-review-r5/FINAL_ORIGINAL_SELF0_AND_WHOLE_REVIEW_CLOSURE_01.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/EXACT_PROOF_APPENDIX_SPEC_01.json', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_01_SHARED.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_02_NONSELF_R3.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_03_SELF1.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_04_BINARY_ABELIAN.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_05_SELF0_NONABELIAN.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_06_WHOLE_CENTRE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_07_REVIEW_EVIDENCE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/VOLUME_08_EXTERNAL_DEFECT_HISTORY.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B00.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B01.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B02.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B03.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B04.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B05.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B06_TRACE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/B07_COMPARISON.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/C01_WHOLE_CYCLIC.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E01_CYCLIC_ACCEPTANCE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E02_NONCYCLIC_ACCEPTANCE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E03_CYCLIC_CLOSURE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E04_CYCLIC_DELTA.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E05_RESPONSE_UH2.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E06_RESPONSE_ENDPOINT.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E07_RESPONSE_ORIGINAL.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/E08_NONCYCLIC_CLOSURE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/G01_M1_M2.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/G02_R0.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/G03_T0.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/G04_INNER.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/G05_MODULE_ODD.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/H01_UNIVERSAL.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/H02_QUOTIENT_SPLIT.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/H03_RANK_TWO.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/H04_CLASS_THREE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/N01_NONCYCLIC.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/N02_RESPONSE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/N03_ADDENDUM.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/R3_A.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/R3_C.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/R3_D.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/R3_E.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/R3_R.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/R3_RESPONSE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/S01_UH2.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/S02_F2G.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/S03_BLOCK.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/S04_LARGE.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/S05_ROTATION.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/X01_OLD_DEFECTS.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/X02_Q8_EXTENSION.md', 'work/session/FRONTIER-20261108-R4/p02-whole-domain-synthesis-r5/PROOF_APPENDICES_01/raw/X03_Q8_RESPONSE.md')
PRESERVED_NOTE_BINDINGS = {'FinitePGroups/FrontierR4/DerivationInnerH1.proof.md': {'note_sha256': '5042e570b50ea2be44a2559b0628ac74ff0d73b2ed6f9d1dad953e3a7a4f499e', 'source_path': 'FinitePGroups/FrontierR4/DerivationInnerH1.lean', 'source_sha256': '4487143399b00ccef3d062b44dea6b222f4f8661bb9b099ae6d72ba58d748986'}, 'FinitePGroups/FrontierR4/KernelProjectionRank.proof.md': {'note_sha256': 'f297d458f7208f921b15e2e01302d00edf2cfbd47c1a96801ac6fcad663474f7', 'source_path': 'FinitePGroups/FrontierR4/KernelProjectionRank.lean', 'source_sha256': 'c1a4d5ccaa1d2d1bc34fe084e8bcc2b56ffd5f8d71ec83528973041774bdebfd'}, 'FinitePGroups/FrontierR4/PGroupNativeInflationRestriction.proof.md': {'note_sha256': '001976b2d4e3934461285797c35c2876fd90d361d353e644a866d5d4c6a27b80', 'source_path': 'FinitePGroups/FrontierR4/PGroupNativeInflationRestriction.lean', 'source_sha256': '08a3d58069e1ab8027ac22b912d4a00390d84640bca0e17735ec5f5d0ace94c0'}, 'FinitePGroups/FrontierR4/PureCovectorSupport.proof.md': {'note_sha256': 'd00ea66beeeb183cf9990c6d721bf05d2a8e052f9b326acd94d83d83c8f23c42', 'source_path': 'FinitePGroups/FrontierR4/PureCovectorSupport.lean', 'source_sha256': '3f9b5278219ce3fb6f490ef7fa36e2ad923b0f215d1aef7b0998329f73b8bc5a'}, 'FinitePGroups/FrontierR4/ScalarRadicalProjection.proof.md': {'note_sha256': 'b4c3d559fe135b3e96dd8b9983488c999ca8f4d57b661e9589a423ee0262a938', 'source_path': 'FinitePGroups/FrontierR4/ScalarRadicalProjection.lean', 'source_sha256': '8415fffc96aedd48912bec632884ca198ac067bc178cec991c827cc2dbf5dde4'}, 'FinitePGroups/Literature/LF01/BlackburnFinal.proof.md': {'note_sha256': '2c1d078ca5acd4cd303dc60982c831d0456b63c6cc1ddabb6c6b04dc54c4bfc8', 'source_path': 'FinitePGroups/Literature/LF01/BlackburnFinal.lean', 'source_sha256': 'd3486d034f8f64f487132daf9c9f65dce14667aee7c9fcb3b34cce8d3fe950ae'}, 'FinitePGroups/Literature/LF02/OperatorThm.proof.md': {'note_sha256': '6a401fe4839a17b920bed845b64af06e661a918fe4ef41276f877863f51074a3', 'source_path': 'FinitePGroups/Literature/LF02/OperatorThm.lean', 'source_sha256': '006ee2279e79e805791de9e8c01168c55bcc366cc4f2a45e58afe51d95f64acd'}, 'FinitePGroups/Literature/LF03/EtaFinal.proof.md': {'note_sha256': 'd552567afc9e5361cfda779891cf6046d2d11c97829a048cdd77652630d195ef', 'source_path': 'FinitePGroups/Literature/LF03/EtaFinal.lean', 'source_sha256': 'c9208d05f4220e652be2e54f9a01214e847ae7bd0f55bc308da1ecb5670b748f'}, 'FinitePGroups/Preliminaries/AbelianMaximal.proof.md': {'note_sha256': 'a87fc8b3cfd54abf36588115a9a99514cae40d8c65c03cc105d898c53e64cd72', 'source_path': 'FinitePGroups/Preliminaries/AbelianMaximal.lean', 'source_sha256': 'c94be48bffb0a1f3016ae5778daa144c65b0c1bd1cff7c9b1ad676411bb653a6'}}
SOURCE_FILES = tuple(sorted(set(SOURCE_FILES) | set(NATURAL_DOCUMENT_PATHS) | set(PDF_DOCUMENT_PATHS) | set(APPENDIX_BOUND_PATHS) | {APPENDIX_MANIFEST}))

SOURCE_FIELDS = (
    "source_type", "source_literal", "source_location", "source_intended",
    "source_prop_decl", "source_relation", "proof_scope", "root_debt",
    "normalized_claim", "parameter_domain", "theorem_locator", "closest_sources",
    "counterexample", "reconstructed_statement", "assumption_delta", "conclusion_delta",
)
SENSITIVE = re.compile(r"(?:^|[./_-])(?:credentials?|secrets?|tokens?|passwords?|auth|capture|private|worker_lease[^/]*)"
                       r"(?:$|[./_-])", re.I)
ASSET_TAG = re.compile(r"\[ASSET:([^\]\s]+)")
LINK = re.compile(r"(?<!!)\[[^\]\n]*\]\(([^)\n]+)\)")
SHA = re.compile(r"^[0-9a-f]{64}$")
TARGET_TOOLS = {"tools/math_asset_index.py","tools/math_asset_migration.py","tools/test_math_asset_migration.py"}

class MigrationError(ValueError):
    pass

def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def relative_path(value: str) -> str:
    if not isinstance(value,str) or not value or "\\" in value or ":" in value or "\x00" in value:
        raise MigrationError("PATH_NOT_REPOSITORY_RELATIVE")
    path=PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or str(path)!=value or any(p.startswith(".") for p in path.parts):
        raise MigrationError("UNSAFE_OR_RUNTIME_PATH")
    if SENSITIVE.search(value):
        raise MigrationError("SENSITIVE_PATH_METADATA_HOLD")
    return value

def checked_path(root: Path, name: str) -> Path:
    target=root/relative_path(name)
    for part in [*reversed(target.parents),target]:
        try: meta=part.lstat()
        except FileNotFoundError: continue
        if stat.S_ISLNK(meta.st_mode) or getattr(meta,"st_file_attributes",0)&1024:
            raise MigrationError("LINK_OR_REPARSE_REJECTED")
    return target

def bind(root: Path, name: str) -> dict:
    path=checked_path(root,name)
    with path.open("rb") as stream:
        h=hashlib.file_digest(stream,"sha256").hexdigest()
    return {"path":name,"bytes":path.stat().st_size,"sha256":h}

def verify_binding(root: Path, ref: dict) -> None:
    if not isinstance(ref,dict) or not SHA.fullmatch(str(ref.get("sha256",""))) or type(ref.get("bytes")) is not int:
        raise MigrationError("MALFORMED_BYTE_BINDING")
    if bind(root,ref["path"]) != {k:ref[k] for k in ("path","bytes","sha256")}:
        raise MigrationError("SOURCE_BYTES_CHANGED:"+ref["path"])

def source_contract_fields(record: dict) -> dict:
    """Verbatim selected canonical fields, never newly assigned truth status."""
    result={}
    for key in SOURCE_FIELDS:
        if key not in record: continue
        value=record[key]
        text=json.dumps(value,ensure_ascii=False)
        result[key]=({"access":"HOLD_SENSITIVE_REFERENCE_NOT_SERIALIZED"}
                     if SENSITIVE.search(text.replace("\\\\","/")) else value)
    return result

def enrich_navigation(index: dict, raw: dict[str,bytes], bindings: dict, mask_source=None, history_metadata=()) -> None:
    """Add derived source/note links in-place; preserves old IDs/rows/status fields."""
    catalog=[]
    for cid,path,role,locator in SOURCE_SPECS:
        catalog.append({"canonical_id":cid,"canonical_record_keys":index["canonical_id_index"].get(cid,[]),
            "path":path,"role":role,"locator":locator,
            "binding":bindings.get(path),
            "access":"HASHED_EXISTING_SOURCE_BYTES" if path in raw else "DEBT_SOURCE_MISSING",
            "original_page_reverified":False,"mathematical_status_changed":False})
    notes=[]
    for module in index["modules"]:
        note=module["proof_note"]["path"]
        if note not in raw: continue
        mentions=set() if raw[note].decode("utf-8-sig").startswith(SOURCE_DEBT_MARKER) else set(ASSET_TAG.findall(raw[note].decode("utf-8-sig")))
        known=sorted(mentions & set(index["canonical_id_index"]))
        unknown=sorted(mentions-set(known))
        module["proof_note"]["referenced_existing_ids"]=known
        module["proof_note"]["unregistered_historical_label_mentions"]=unknown
        module["proof_note"]["complete_natural_proof_verified"]=False
        for cid in known:
            module["canonical_record_keys"].extend(index["canonical_id_index"][cid])
        module["canonical_record_keys"]=sorted(set(module["canonical_record_keys"]))
        notes.append({"path":note,"module":module["module"],"sha256":bindings[note]["sha256"],
                      "existing_ids":known,"unregistered_labels":unknown,
                      "qualification":"DOCUMENTATION_LINKS_NOT_KERNEL_OR_SEMANTIC_CERTIFICATION"})
    for record in index["canonical_records"]:
        linked=[n for n in notes if record["canonical_id"] in n["existing_ids"]]
        record["adjacent_note_paths"]=sorted(n["path"] for n in linked)
        record["modules"]=sorted(set(record["modules"])|{n["module"] for n in linked})
        record["bound_source_paths"]=sorted(s["path"] for s in catalog if s["canonical_id"]==record["canonical_id"])
    thesis=[r for r in index["canonical_records"] if r["ledger_path"]=="docs/registry/theorems.jsonl" and
            (r["canonical_id"].startswith("THESIS-") or r["canonical_id"]=="EXT-WEN1-TH11")]
    index["migration_navigation"]={
        "schema":"MATHEMATICAL_ASSET_SOURCE_LINKS_V1",
        "authority":"Derived links inside the existing index; original registry/Main retain all truth.",
        "source_catalog":catalog,"adjacent_notes":notes,
        "historical_thesis_source_record_keys":[r["record_key"] for r in thesis],
        "historical_thesis_composition":{"thesis_prefixed":sum(r["canonical_id"].startswith("THESIS-") for r in thesis),
                                        "external_wen1":sum(r["canonical_id"]=="EXT-WEN1-TH11" for r in thesis)},
        "new_mathematical_ids":[],"discharged_obligations":[],
    }

    if mask_source is not None:
        add_documentation_navigation(index,raw,bindings,mask_source,list(history_metadata))

def permitted_target(path: str) -> bool:
    relative_path(path)
    return (path in TARGET_TOOLS or path=="article/README.md" or
            path.startswith("FinitePGroups/") and path.endswith((".proof.md","/SourceMap.md")) or
            path.startswith("docs/reference/") and path.endswith((".md",".json")))

def protected_names(root: Path) -> set[str]:
    """All current mathematical Lean plus canonical byte sources remain exact."""
    names={"FinitePGroups.lean"}
    # Do not follow reparse directories. Check before traversing each level.
    pending=[root/"FinitePGroups"]
    while pending:
        directory=pending.pop()
        checked_path(root,directory.relative_to(root).as_posix())
        for path in sorted(directory.iterdir()):
            checked_path(root,path.relative_to(root).as_posix())
            if path.is_dir(): pending.append(path)
            elif path.suffix==".lean":names.add(path.relative_to(root).as_posix())
    for path in (root/"docs/registry").iterdir():
        if path.suffix in {".json",".jsonl"}:names.add(path.relative_to(root).as_posix())
    if (root/"docs/LITERATURE_LEDGER.jsonl").exists():names.add("docs/LITERATURE_LEDGER.jsonl")
    return names

def markdown_links(root: Path, target: str, raw: bytes, proposed: set[str]) -> list[str]:
    """Check only local Markdown destinations, never open their contents."""
    result=[]
    for value in LINK.findall(active_markdown_text(raw.decode("utf-8-sig"))):
        value=value.strip().split(" ",1)[0]
        if value.startswith(("https://","http://","mailto:","#")): continue
        value=unquote(value.split("#",1)[0])
        if not value:continue
        # Resolve relative links lexically; no links/reparse targets are followed.
        parts=list(PurePosixPath(target).parent.parts)
        if value.startswith(("/", "\\")): raise MigrationError("ABSOLUTE_DOCUMENT_LINK")
        for part in value.split("/"):
            if part in {"","."}:continue
            if part=="..":
                if not parts:raise MigrationError("DOCUMENT_LINK_ESCAPES_ROOT")
                parts.pop()
            else:parts.append(part)
        name="/".join(parts)
        path=checked_path(root,name)
        if name not in proposed and not path.exists():
            raise MigrationError("BROKEN_DOCUMENT_LINK:"+target+" -> "+name)
        result.append(name)
    return sorted(set(result))

def validate_plan(root: Path, plan: dict, *, candidate_root: Path|None=None, installed=False) -> dict:
    if plan.get("schema")!="MATH_ASSET_MIGRATION_PLAN_V1":
        raise MigrationError("MIGRATION_SCHEMA")
    if plan.get("mathematical_status_changes")!=[] or plan.get("new_canonical_ids")!=[]:
        raise MigrationError("MIGRATION_CANNOT_CERTIFY_OR_CREATE_IDS")
    refs=plan.get("protected_sources",[])
    names=[r.get("path") for r in refs]
    if len(names)!=len(set(names)) or set(names)!=protected_names(root):
        raise MigrationError("PROTECTED_MATH_SOURCE_SET_MISMATCH")
    for ref in refs+plan.get("evidence_sources",[]):verify_binding(root,ref)
    entries=plan.get("targets",[])
    if not entries:raise MigrationError("EMPTY_MIGRATION_PLAN")
    targets=[e.get("install_to") for e in entries]
    if any(not isinstance(p,str) or not permitted_target(p) for p in targets):
        raise MigrationError("TARGET_OUTSIDE_DOCUMENTATION_SLICE")
    if len(targets)!=len(set(p.casefold() for p in targets)):
        raise MigrationError("DUPLICATE_OR_CASE_ALIAS_TARGET")
    proposed=set(targets);checked=[];raw_by_target={}
    for entry in entries:
        name=entry["install_to"];target=checked_path(root,name)
        if not SHA.fullmatch(str(entry.get("sha256",""))) or type(entry.get("bytes")) is not int:
            raise MigrationError("MALFORMED_TARGET_BINDING")
        before=entry.get("expected_before_sha256")
        if before is not None and not SHA.fullmatch(str(before)):
            raise MigrationError("MALFORMED_BASELINE_BINDING")
        if installed:
            raw=target.read_bytes()
        else:
            if candidate_root is None:raise MigrationError("CANDIDATE_ROOT_REQUIRED")
            actual=sha256(target.read_bytes()) if target.is_file() else None
            if actual!=before:raise MigrationError("TARGET_BASELINE_CHANGED:"+name)
            raw=checked_path(candidate_root,entry["candidate_path"]).read_bytes()
        if len(raw)!=entry["bytes"] or sha256(raw)!=entry["sha256"]:
            raise MigrationError("TARGET_BYTES_MISMATCH:"+name)
        raw_by_target[name]=raw
        links=markdown_links(root,name,raw,proposed) if name.endswith(".md") else []
        checked.append({"path":name,"sha256":entry["sha256"],"local_link_count":len(links)})
    for relocation in plan.get("verbatim_relocations",[]):
        ref=relocation["original"];verify_binding(root,ref)
        target=relocation["install_to"]
        if target not in raw_by_target:raise MigrationError("RELOCATION_TARGET_NOT_IN_BATCH")
        original=checked_path(root,ref["path"]).read_bytes()
        if not raw_by_target[target].endswith(original):
            raise MigrationError("VERBATIM_ORIGINAL_NOT_PRESERVED")
    return {"schema":"MATH_ASSET_MIGRATION_CHECK_V1","status":"PASS",
            "phase":"INSTALLED_BYTES_VERIFIED" if installed else "CANDIDATE_BYTES_VERIFIED",
            "targets":checked,"protected_source_count":len(refs),
            "evidence_source_count":len(plan.get("evidence_sources",[])),
            "new_canonical_ids":[],"discharged_obligations":[],
            "qualification":"Byte/path/link preservation only; no independent mathematical completeness decision."}


# This marker denotes source/debt navigation, never mathematical certification.
SOURCE_DEBT_MARKER = "<!-- FPG_SOURCE_DEBT_NAVIGATION_V1 -->"
TREE_SOURCE_MAP = "FinitePGroups/SourceMap.md"
SOURCE_MATERIAL_MAP = "docs/reference/source-materials.generated.md"
SHA_TEXT = re.compile(r"\b[0-9a-f]{64}\b")
NATURAL_HEADING = re.compile(r"^#{1,4}\s+(.+)$")
SOURCE_PATH_TEXT = re.compile(r"(?<![\w:/\\])(?:FinitePGroups|article|Research|docs|work)/[^\s\"'\x60<>|,;)\]}]+")
PROJECT_FQN_TEXT = re.compile(r"\b(?:FPG|FinitePGroups)(?:\.[\w']+)+")

def source_module_role(text, declarations, mask_source):
    if declarations:return "MATHEMATICAL_DECLARATION_SOURCE"
    lines=[s.strip() for s in mask_source(text).splitlines() if s.strip()]
    if lines and all(s=="prelude" or re.fullmatch(r"(?:(?:public|private)\s+)?import\s+\S+(?:\s+\S+)*",s) for s in lines):
        return "IMPORT_AGGREGATOR_NO_INDEPENDENT_STATEMENT"
    return "COMMAND_SOURCE_WITHOUT_LEXICAL_DECLARATIONS"

def source_header_span(text, line, next_line, mask_source, context=None):
    """Exact source before a lexical body boundary, not an elaborated type."""
    if context is None:
        original=text.splitlines(keepends=True);offsets=[0]
        for s in original:offsets.append(offsets[-1]+len(s))
        clean=mask_source(text)
    else:original,offsets,clean=context
    start=offsets[line-1];finish=offsets[min(next_line-1,len(original))]
    depth=0;stop=finish;boundary="NEXT_DECLARATION_OR_EOF_NOT_A_COMPLETE_TYPE";i=start
    while i<finish:
        c=clean[i]
        if c in "([{":depth+=1
        elif c in ")]}":depth=max(0,depth-1)
        if depth==0:
            if clean.startswith(":=",i):
                stop=i;boundary="BEFORE_LEXICAL_ASSIGNMENT";break
            if clean.startswith("where",i) and (i==0 or not (clean[i-1].isalnum() or clean[i-1]=="_")) and (i+5==len(clean) or not (clean[i+5].isalnum() or clean[i+5]=="_")):
                stop=i;boundary="BEFORE_WHERE_FIELDS_OR_BODY";break
            if c=="|" and "\n" in clean[start:i] and not clean[clean.rfind("\n",start,i)+1:i].strip():
                stop=i;boundary="BEFORE_EQUATION_OR_CONSTRUCTOR";break
        i+=1
    return {"start_line":line,"end_line":line+text[start:stop].count("\n"),
            "text":text[start:stop].rstrip(),"boundary":boundary,"complete_elaborated_type":False}

def source_scope_material(text, mask_source):
    clean=mask_source(text).splitlines();original=text.splitlines();result=[]
    for i,s in enumerate(clean):
        if re.match(r"^\s*(?:universe|universes|variable|variables|include|omit|namespace|section|end)\b",s):
            j=i+1
            while re.match(r"^\s*variables?\b",s) and j<len(clean) and clean[j].strip() and clean[j][:1].isspace() and j-i<80:j+=1
            result.append({"start_line":i+1,"end_line":j,"text":"\n".join(original[i:j])})
    return result

def source_preamble(text, first_declaration_line):
    lines=text.splitlines();end=min(first_declaration_line-1,len(lines),120)
    return {"start_line":1,"end_line":end,"text":"\n".join(lines[:end]),"truncated":first_declaration_line-1>120}

def has_source_statement(record):
    fields=record.get("source_contract_fields",{})
    return any(fields.get(k) for k in ("source_literal","source_intended","normalized_claim","reconstructed_statement","source_location","theorem_locator"))

def add_documentation_navigation(index, raw, bindings, mask_source, history_metadata):
    from collections import defaultdict,Counter
    records={r["record_key"]:r for r in index["canonical_records"]}
    module_paths={m["path"]:m["module"] for m in index["modules"]}
    declarations=defaultdict(list);fqn_modules=defaultdict(set)
    for d in index["lexical_declaration_candidates"]:
        declarations[d["module"]].append(d);fqn_modules[d["candidate_fqn"]].add(d["module"])
    by_sha=defaultdict(list);by_path=defaultdict(list);by_fqn=defaultdict(set)
    for r in index["canonical_records"]:
        for mention in r.get("recorded_sha256_mentions",[]):
            by_sha[mention["sha256"]].append({"record_key":r["record_key"],"field_pointer":mention["field_pointer"]})
        for ref in r["references"]["paths"]:by_path[ref["path"]].append(r["record_key"])
        for ref in r["registered_fqn_mentions"]:by_fqn[ref["text"]].add(r["record_key"])
    documents=[];by_digest=defaultdict(list)
    for path in sorted(set(NATURAL_DOCUMENT_PATHS)|set(PDF_DOCUMENT_PATHS)):
        if path not in raw:
            documents.append({"path":path,"access":"DEBT_SELECTED_SOURCE_MISSING","binding":None,
                              "module_navigation_links":[],"canonical_record_keys":sorted(set(by_path[path]))})
            continue
        data=raw[path];digest=bindings[path]["sha256"];by_digest[digest].append(path)
        keys=set(by_path[path]);shared=[];explicit_modules=set();headings=[]
        for cid,selected_path,_role,_locator in SOURCE_SPECS:
            if selected_path==path:keys.update(index["canonical_id_index"].get(cid,[]))
        if path in NATURAL_DOCUMENT_PATHS:
            text=data.decode("utf-8-sig")
            headings=[{"line":i,"text":hit.group(1)} for i,s in enumerate(text.splitlines(),1) if (hit:=NATURAL_HEADING.match(s))]
            for ref in SOURCE_PATH_TEXT.findall(text):
                ref=ref.rstrip(".:")
                if ref in module_paths:explicit_modules.add(module_paths[ref])
            for fqn in PROJECT_FQN_TEXT.findall(text):explicit_modules.update(fqn_modules.get(fqn,()))
            for h in sorted(set(SHA_TEXT.findall(text))):
                for match in by_sha.get(h,[]):
                    keys.add(match["record_key"]);shared.append({"sha256":h,**match})
        links=[{"module":name,"basis":"EXPLICIT_SOURCE_PATH_OR_CURRENT_LEXICAL_NAME_MENTION"} for name in sorted(explicit_modules)]
        for key in sorted(keys):
            for name in records[key]["modules"]:
                links.append({"module":name,"basis":"RELATED_CANONICAL_REFERENCE_OR_SHARED_RECORDED_HASH","record_key":key})
        ids=sorted({v["value"] for key in keys for v in records[key]["explicit_identity_fields"] if v["field"].lower()=="source_id"})
        documents.append({"path":path,"binding":{k:bindings[path][k] for k in ("path","bytes","sha256")},
            "access":"EXPLICIT_SELECTED_SOURCE_BYTES_BOUND","role":
            ("HISTORICAL_NATURAL_ARGUMENT_NOT_CURRENT_CERTIFICATION" if path in NATURAL_DOCUMENT_PATHS else
             "PROJECT_PDF_RENDER_NOT_ORIGINAL_SOURCE" if path.startswith(("tmp/pdfs/","work/thesis-latex/")) else
             "EXISTING_PDF_IDENTITY_AND_PAGES_NOT_REVERIFIED"),
            "headings":headings,"canonical_record_keys":sorted(keys),"recorded_source_ids":ids,
            "source_identity_state":"RECORDED_IDS_NOT_PAGE_REVERIFIED" if ids else "DEBT_NO_CURRENT_SOURCE_ID_BINDING",
            "shared_recorded_hashes":shared,"module_navigation_links":links,
            "original_pages_reverified":False,"mathematical_qualification_granted":False})
    doc_by_module=defaultdict(set)
    for doc in documents:
        if doc["path"] not in NATURAL_DOCUMENT_PATHS:continue
        for link in doc["module_navigation_links"]:doc_by_module[link["module"]].add(doc["path"])
    history=[{**item,"canonical_record_keys":sorted(set(by_path.get(item["path"],[]))),
              "access":"METADATA_ONLY_TARGET_NOT_OPENED","role":"PRESERVED_HISTORICAL_HANDOFF_NOT_REVALIDATED"}
             for item in history_metadata if item["path"].endswith(".md")]
    history_set={x["path"] for x in history}
    for m in index["modules"]:
        path=m["path"];text=raw[path].decode("utf-8-sig");ds=declarations[m["module"]]
        clean=mask_source(text);mask_cached=lambda _text:clean
        original=text.splitlines(keepends=True);offsets=[0]
        for s in original:offsets.append(offsets[-1]+len(s))
        role=source_module_role(text,ds,mask_cached)
        for i,d in enumerate(ds):
            d["source_header"]=source_header_span(text,d["line"],ds[i+1]["line"] if i+1<len(ds) else len(original)+1,mask_cached,(original,offsets,clean))
            d["canonical_record_keys"]=sorted(by_fqn.get(d["candidate_fqn"],()))
            d["debt_details"]={
                "registered_identity":"RECORDED_FQN_TEXT_REQUIRES_ELABORATED_MATCH" if d["canonical_record_keys"] else
                                      "NO_DIRECT_CANONICAL_FQN_BINDING_INTERNAL_OR_UNREGISTERED_SCOPE_UNDECIDED",
                "premises":"EXACT_SOURCE_HEADER_AND_SCOPE_MATERIAL_ONLY_IMPLICIT_ELABORATION_NOT_RECHECKED",
                "natural_derivation":"HISTORICAL_MATERIAL_LINKS_DO_NOT_CERTIFY_THIS_DECLARATION",
                "formal_qualification":"EXISTING_REGISTRY_AND_MAIN_CERTIFICATES_NOT_REISSUED_BY_DOCUMENTATION"}
        note=m["proof_note"]["path"];note_bytes=raw.get(note)
        note_kind=("MISSING" if note_bytes is None else
                   "SOURCE_AND_PROOF_DEBT_NAVIGATION" if note_bytes.decode("utf-8-sig").startswith(SOURCE_DEBT_MARKER) else
                   "EXISTING_NATURAL_NOTE_NOT_AUTOMATICALLY_CERTIFIED")
        current_records=[records[k] for k in m["canonical_record_keys"]]
        linked_history=sorted({p["path"] for r in current_records for p in r["references"]["paths"] if p["path"] in history_set})
        debt=[]
        if role=="MATHEMATICAL_DECLARATION_SOURCE":
            if not current_records:debt.append({"kind":"NO_CANONICAL_SOURCE_RECORD_ASSOCIATION","subject":path})
            if not any(has_source_statement(r) for r in current_records):debt.append({"kind":"NO_RECORDED_ORIGINAL_S_FIELDS","subject":path})
            if note_kind in {"MISSING","SOURCE_AND_PROOF_DEBT_NAVIGATION"}:
                debt.append({"kind":"COMPLETE_NATURAL_DERIVATION_NOT_ESTABLISHED_BY_THIS_PAGE","subject":note,"declaration_lines":[d["line"] for d in ds]})
        m["documentation"]={"role":role,"entry_path":note if role=="MATHEMATICAL_DECLARATION_SOURCE" else TREE_SOURCE_MAP,
            "note_kind":note_kind,"source_statement_record_keys":[r["record_key"] for r in current_records if has_source_statement(r)],
            "scope_material":source_scope_material(text,mask_cached),"opening_source_material":source_preamble(text,ds[0]["line"] if ds else len(original)+1),
            "historical_natural_document_paths":sorted(doc_by_module[m["module"]]),
            "historical_handoff_paths":linked_history,"specific_unpaid_details":debt,
            "mathematical_status_changed":False,"independent_proof_verified":False}
        m["proof_note"]["documentation_kind"]=note_kind
    nav=index["migration_navigation"]
    nav["source_document_navigation"]={"schema":"MATHEMATICAL_SOURCE_DOCUMENT_NAVIGATION_V1",
        "selected_documents":documents,"same_byte_alias_groups":[{"sha256":h,"paths":ps} for h,ps in sorted(by_digest.items()) if len(ps)>1],
        "historical_handoff_metadata":history,
        "qualification":"Source/hash/module associations are navigation. A shared recorded SHA may bind an input or parent, never automatically the theorem's complete natural proof.",
        "module_map_entry":TREE_SOURCE_MAP,"source_material_entry":SOURCE_MATERIAL_MAP,
        "new_source_ids":[],"new_mathematical_ids":[],"discharged_obligations":[]}
    nav["source_document_navigation"]["historical_exact_appendices"]=appendix_navigation(raw,bindings)
    for r in index["canonical_records"]:
        r["documentation_entry_paths"]=sorted({m["documentation"]["entry_path"] for m in index["modules"] if m["module"] in r["modules"]})
    nav["documentation_summary"]={"module_denominator":len(index["modules"]),
        "roles":dict(sorted(Counter(m["documentation"]["role"] for m in index["modules"]).items())),
        "note_kinds":dict(sorted(Counter(m["documentation"]["note_kind"] for m in index["modules"]).items())),
        "mathematical_modules_missing_adjacent_entry":sum(m["documentation"]["role"]=="MATHEMATICAL_DECLARATION_SOURCE" and m["documentation"]["note_kind"]=="MISSING" for m in index["modules"]),
        "selected_natural_document_paths":len(NATURAL_DOCUMENT_PATHS),"selected_pdf_paths":len(PDF_DOCUMENT_PATHS),
        "historical_handoff_metadata_count":len(history),"complete_natural_proofs_newly_certified":0,
        "coverage_is_not_mathematical_completion":True}

def relative_doc_link(origin, target, label=None, fragment=""):
    import posixpath
    from urllib.parse import quote
    rel=posixpath.relpath(target,posixpath.dirname(origin))
    safe_label=(label or target).replace("|","&#124;").replace("[","&#91;").replace("]","&#93;")
    return "["+safe_label+"]("+quote(rel,safe="/._-")+(("#"+fragment) if fragment else "")+")"

def markdown_literal(value):
    if not isinstance(value,str):value=json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)
    fence="~"*(max([len(x) for x in re.findall(r"~+",value)]+[2])+1)
    return fence+"\n"+value+"\n"+fence

def active_markdown_text(text):
    """Fenced verbatim source is not an active Markdown link."""
    kept=[];fence=None
    for line in text.splitlines(keepends=True):
        match=re.match(r"^ {0,3}([`~]{3,})(.*)$",line.rstrip("\r\n"))
        if fence is None:
            if match and len(set(match.group(1)))==1:
                fence=(match.group(1)[0],len(match.group(1)));kept.append("\n")
            else:kept.append(line)
        elif match and set(match.group(1))=={fence[0]} and len(match.group(1))>=fence[1] and not match.group(2).strip():
            fence=None;kept.append("\n")
        else:kept.append("\n")
    return "".join(kept)


def appendix_navigation(raw, bindings):
    if APPENDIX_MANIFEST not in raw:
        return {"state":"DEBT_SELECTED_APPENDIX_MANIFEST_MISSING","manifest_path":APPENDIX_MANIFEST,"sources":[],"volumes":[]}
    if sha256(raw[APPENDIX_MANIFEST])!=APPENDIX_MANIFEST_SHA256:
        raise MigrationError("ORIGINAL_APPENDIX_MANIFEST_CHANGED")
    value=json.loads(raw[APPENDIX_MANIFEST].decode("utf-8-sig"))
    sources=value.get("sources",[]);volumes=value.get("volumes",[])
    declared={s[k] for s in sources for k in ("source_path","appendix_path")}|{v["path"] for v in volumes}|{value["spec_path"]}
    if declared!=set(APPENDIX_BOUND_PATHS):raise MigrationError("APPENDIX_EXPLICIT_ALLOWLIST_MISMATCH")
    if value.get("proof_kind")!="NONE" or value.get("discharged_obligations")!=[]:
        raise MigrationError("HISTORICAL_APPENDIX_SCOPE_CHANGED")
    for s in sources:
        for key in ("source_path","appendix_path"):
            p=s[key]
            if p not in raw or len(raw[p])!=s["bytes"] or sha256(raw[p])!=s["sha256"]:
                raise MigrationError("APPENDIX_BYTE_BINDING_MISMATCH:"+p)
        if s.get("byte_identical") is not True or raw[s["source_path"]]!=raw[s["appendix_path"]]:
            raise MigrationError("APPENDIX_NOT_VERBATIM")
    for v in volumes:
        if v["path"] not in raw or len(raw[v["path"]])!=v["bytes"] or sha256(raw[v["path"]])!=v["sha256"]:
            raise MigrationError("APPENDIX_VOLUME_BINDING_MISMATCH:"+v["path"])
    if sha256(raw[value["spec_path"]])!=value["spec_sha256"]:raise MigrationError("APPENDIX_SPEC_BINDING_MISMATCH")
    return {"schema":"PRESERVED_EXACT_APPENDIX_NAVIGATION_V1","state":"ORIGINAL_MANIFEST_AND_BYTES_MATCH",
            "manifest_binding":{k:bindings[APPENDIX_MANIFEST][k] for k in ("path","bytes","sha256")},
            "spec_binding":{k:bindings[value["spec_path"]][k] for k in ("path","bytes","sha256")},
            "sources":sources,"volumes":volumes,"original_proof_kind":value["proof_kind"],
            "original_discharged_obligations":value["discharged_obligations"],
            "qualification":"The 43 entries preserve their individual historical kind/scope. STRICT_PROOF is not converted to current Lean ancestor payment."}

def render_appendix_section(index, origin):
    from collections import Counter
    value=index["migration_navigation"]["source_document_navigation"]["historical_exact_appendices"]
    lines=["","## 原43项证明附件：保留每项 kind / scope",""]
    if value["state"]!="ORIGINAL_MANIFEST_AND_BYTES_MATCH":
        return lines+["原附件manifest或绑定未齐，来源仍欠账。"]
    lines += [relative_doc_link(origin,value["manifest_binding"]["path"],"原 EXACT_APPENDIX_BINDING_01.json")+
              "；SHA256 `"+value["manifest_binding"]["sha256"]+"`。","",
              "这43项是原 Markdown 证明/修订/审阅材料，不是43份PDF。全部43原件、43逐字副本、8卷和原spec已按原manifest核字节；"
              "原manifest仍为 proof_kind=NONE、discharged_obligations=[]。","",
              markdown_literal(dict(sorted(Counter(s["kind"] for s in value["sources"]).items()))),"",
              "| 原附件ID | 原件与原样副本 | 原kind | 原scope |",
              "| --- | --- | --- | --- |"]
    for s in value["sources"]:
        scope=s["scope"].replace("|","&#124;").replace("\n"," ")
        lines+=["| "+s["id"]+" | "+relative_doc_link(origin,s["source_path"],"原件")+" / "+
                relative_doc_link(origin,s["appendix_path"],"原逐字附件")+" | "+s["kind"]+" | "+scope+" |"]
    lines+=["","八卷原汇编（保留来源与修正边界，不转为新付Lean父义务）：",""]
    lines+=["- "+relative_doc_link(origin,v["path"],v["path"])+"；SHA256 `"+v["sha256"]+"`。" for v in value["volumes"]]
    lines+=[""]
    return lines


def render_module_debt_note(index, module):
    info=module["documentation"];origin=module["proof_note"]["path"]
    if info["role"]!="MATHEMATICAL_DECLARATION_SOURCE":raise MigrationError("NON_MATHEMATICAL_MODULE_HAS_NO_PROOF_DEBT_NOTE")
    records={r["record_key"]:r for r in index["canonical_records"]};modules={m["module"]:m for m in index["modules"]}
    selected={x["path"]:x for x in index["migration_navigation"]["source_document_navigation"]["selected_documents"]}
    decls=[d for d in index["lexical_declaration_candidates"] if d["module"]==module["module"]]
    lines=[SOURCE_DEBT_MARKER,"","# "+module["module"]+" — 来源、声明与证明欠账","",
        "> 本页按这个模块的实际源码和原 canonical 字段生成相邻导航，不是已完成的自然证明，也不是新的 L2/L3/L4 证书。",
        "> 原账本的 FORMAL_UNPAID 等状态如有会原样列出；本页不把历史 PASS 升级为当前证书，也不撤销既有合法证书。","",
        relative_doc_link(origin,module["path"],"原 Lean 源")+" · "+relative_doc_link(origin,TREE_SOURCE_MAP,"全树入口")+
        " · "+relative_doc_link(origin,SOURCE_MATERIAL_MAP,"原件与历史自然稿")+" · "+
        relative_doc_link(origin,"docs/reference/math-asset-index.generated.json","完整派生索引"),"",
        "## 当前原源绑定与实际角色","",
        "- 模块："+module["module"],"- 原源路径："+module["path"],
        "- 原源 SHA256：`"+module["source_sha256"]+"`；字节数："+str(module["source_bytes"])+"。",
        "- 本页定位到 "+str(len(decls))+" 个词法声明候选；它们不自动等于完整 elaborated FQN 清单。",
        "- 根导入关系：`"+module["root_qualification"]+"`。模块 import 与声明实际 BODY 依赖不同。","",
        "## 原句 S、已有身份与原账本状态",""]
    if not module["canonical_record_keys"]:
        lines+=["当前原账本没有通过现有路径/FQN字段关联到这个模块的记录。原句 S、SOURCE_ID 和独立数学资产边界尚未建立；不能据文件名新造 ID。",""]
    for key in module["canonical_record_keys"]:
        r=records[key]
        lines+=["### "+r["canonical_id"]+" · "+r["record_key"],"",
          relative_doc_link(origin,r["ledger_path"],"原 canonical 文件")+"；精确定位：`"+json.dumps(r["record_locator"],ensure_ascii=False,sort_keys=True)+"`。",
          "原账本 SHA256：`"+r["ledger_sha256"]+"`。这些是关联记录，不能把父资产/消费者记录自动当作本声明的所有权。","",
          "原 source/statement 字段：",markdown_literal(r["source_contract_fields"]) if r["source_contract_fields"] else
          "该记录没有所选 source_literal/source_location/source_intended/原 S 字段；该来源定位仍缺。","",
          ("原句/定位字段见上方原记录。" if has_source_statement(r) else
           "该记录未给出原句 S 或原文定位；source_relation/proof_scope 等分类不能补作原句。"),"",
          "原身份字段：",markdown_literal(r["explicit_identity_fields"]),
          "原状态（原样保留，不在此重签）：",markdown_literal(r["original_status_fields"]),""]
    lines+=["## 源码中的前提与作用域资料","",
      "以下保留原文件开头及 universe/variable/namespace/section 等实际位置。它们不是经过 elaborator 展开的类型；"
      "隐式实例、局部上下文和实际 S→L 对齐仍须使用既有数学认证链。",""]
    opening=info["opening_source_material"]
    lines+=["原文件 L1–L"+str(opening["end_line"])+("（120行显示上限，余文见原件）：" if opening["truncated"] else "："),
            markdown_literal(opening["text"]),""]
    for s in info["scope_material"]:
        lines+=["作用域原文 L"+str(s["start_line"])+"–L"+str(s["end_line"])+"：",markdown_literal(s["text"]),""]
    lines+=["## 逐声明定位与未付证据","",
       "每项给出实际源行、词法名称和原类型头片段；`:=`/`where` 前截取不是全 elaborated type。"
       "完整证明体仍在原 Lean 文件，当前形式资格由原证书与 Main 判定。",""]
    for d in decls:
        h=d["source_header"]
        lines+=["### L"+str(d["line"])+" · "+d["candidate_fqn"],"",
          "- 原词法种类：`"+d["kind"]+"`；声明原名：`"+d["declared_text"]+"`；private 修饰："+str(d["private_modifier"])+"。",
          "- 原文位置："+relative_doc_link(origin,module["path"],module["path"]+" L"+str(h["start_line"])+"–L"+str(h["end_line"]),fragment="L"+str(h["start_line"]))+"。",
          "- 原头部结束方式：`"+h["boundary"]+"`。",markdown_literal(h["text"]),""]
        if d["canonical_record_keys"]:
            lines+=["直接登记该 FQN 文本的原记录："+", ".join("`"+k+"`" for k in d["canonical_record_keys"])+"。"]
        else:lines+=["未找到直接登记此 FQN 文本的 canonical 记录；它可能是内部辅助声明，独立资产边界未据此判定。"]
        lines+=["本项未由本页支付：完整实例/隐式量词展开与原 S 对齐、覆盖本声明的完整自然推导、同版本当前形式与语义证据。"
                "下节历史材料只按实际关联入口提供；不能用相关文件或旧 PASS 代替这些证据。",""]
    lines+=["## 实际父模块与消费者","",
       "以下是源码 import 图；不冒充经内核检查的 type/body 声明 DAG。","",
       "| 关系 | 模块 | 原 Lean | 相邻说明/入口 |","| --- | --- | --- | --- |"]
    for relation,names in [("直接父模块",module["parents"]),("直接消费者",module["consumers"])]:
        for name in names:
            other=modules[name];entry=other["documentation"]["entry_path"]
            lines+=["| "+relation+" | "+name+" | "+relative_doc_link(origin,other["path"],"源")+" | "+relative_doc_link(origin,entry,"入口")+" |"]
        if not names:lines+=["| "+relation+" | 当前本地 import 图无条目 | — | — |"]
    lines+=["","外部 imports（不因导入而支付全部库证明）：",markdown_literal(module["external_imports"]),""]
    lines+=["## 既有自然论证与 HAND 原路径",""]
    paths=info["historical_natural_document_paths"]
    if not paths:lines+=["本次明确选定的74件自然稿中，未找到能按当前路径/词法名/原记录字节关联到该模块的条目。"
                         "这不证明历史上没有自然证明；尚缺与本模块具体原句和声明范围绑定的完整推导入口。",""]
    for path in paths:
        doc=selected[path];title=(doc.get("headings") or [{}])[0].get("text",path)
        lines+=[relative_doc_link(origin,path,title),"",
                "原字节 SHA256：`"+doc["binding"]["sha256"]+"`；角色：`"+doc["role"]+"`。"
                "关联可来自共同记录的输入/父资产 SHA；只作导航，不能据此认定整稿覆盖本模块全部声明。",""]
    if info["historical_handoff_paths"]:
        lines+=["原记录实际引用的 HAND 文件（只核当前路径元数据，本批未重新读取/认证其内容）：",""]
        lines+=["- "+relative_doc_link(origin,p,p) for p in info["historical_handoff_paths"]]
        lines+=[""]
    else:lines+=["当前关联原记录没有命中现存 Research/Handoffs 的精确路径；没有补造 HAND 引用。",""]
    lines+=["## 此模块的具体缺口","",markdown_literal(info["specific_unpaid_details"]),"",
       "本页完整性仅指这些原源、身份、声明与依赖入口可找到；自然证明、原件页核验和数学认证仍分别按原账本及正式 Main 链处理。",""]
    return "\n".join(lines).encode("utf-8")

def render_tree_source_map(index):
    origin=TREE_SOURCE_MAP;summary=index["migration_navigation"]["documentation_summary"]
    lines=["# 单树数学资产：逐模块来源与证明入口","",
       "此页从实际 Lean 源、现有 canonical 记录和明确选定的历史材料生成。没有生成新的数学 ID 或第二份真值账本。"
       "相邻来源/债务说明不等于完整自然证明，纯 import 聚合模块不负担凭空设立的独立定理。","",
       relative_doc_link(origin,"docs/reference/repository-asset-locator.md","总入口")+" · "+
       relative_doc_link(origin,"docs/reference/math-asset-index.generated.json","完整可查询索引")+" · "+
       relative_doc_link(origin,SOURCE_MATERIAL_MAP,"PDF/自然稿/HAND来源")+" · "+
       relative_doc_link(origin,"FinitePGroups/Thesis/SourceMap.md","历史44条原句"),"",
       "## 实际分母与资格","",markdown_literal(summary),"",
       "## 每个实际模块","",
       "| 模块 | 实际角色 | 原源 | 相邻说明或聚合入口 | 词法声明数 |",
       "| --- | --- | --- | --- | ---: |"]
    for m in index["modules"]:
        info=m["documentation"]
        link=relative_doc_link(origin,info["entry_path"],"来源/证明入口") if info["role"]=="MATHEMATICAL_DECLARATION_SOURCE" else "见下方聚合/命令模块原 imports"
        lines+=["| "+m["module"]+" | "+info["role"]+" | "+relative_doc_link(origin,m["path"],"Lean")+" | "+link+" | "+str(m["lexical_declaration_count"])+" |"]
    lines+=["","## 聚合与命令模块：没有独立数学声明的定位",""]
    for m in index["modules"]:
        if m["documentation"]["role"]=="MATHEMATICAL_DECLARATION_SOURCE":continue
        lines+=["### "+m["module"],"",
          relative_doc_link(origin,m["path"],"实际原源")+"；SHA256 `"+m["source_sha256"]+"`。",
          "实际角色：`"+m["documentation"]["role"]+"`。0个词法声明不等于全环境无声明的形式结论。","",
          "原 imports：",markdown_literal(m["imports"]),"","原文件开头：",
          markdown_literal(m["documentation"]["opening_source_material"]["text"]),""]
    lines+=["## 证据边界","",
        "S/FQN/前提的资料来自每个模块自己的原源码和原账本字段；未登记、未匹配、未展开和缺完整推导均在相邻页逐声明明确。"
        "现存9份自然说明保留原字节；新生成来源/债务页只解决可发现性。"
        "原始稿、失败记录、反例、PDF和历史路径均保留。",""]
    return "\n".join(lines).encode("utf-8")

def render_source_material_map(index):
    origin=SOURCE_MATERIAL_MAP;nav=index["migration_navigation"]["source_document_navigation"]
    natural=[d for d in nav["selected_documents"] if d["path"] in NATURAL_DOCUMENT_PATHS]
    pdfs=[d for d in nav["selected_documents"] if d["path"] in PDF_DOCUMENT_PATHS]
    natural_groups={d["binding"]["sha256"] for d in natural if d.get("binding")}
    lines=["# 原件、历史自然稿与 HAND 入口","",
      "本表是现有索引的来源视图。选定原件只核当前字节和引用关系，没有重新逐页审核，没有新 SOURCE_ID。"
      "相同 SHA 仅表示同一组文件字节；版本/作者/原文页身份仍以原来源记录为准。","",
      relative_doc_link(origin,TREE_SOURCE_MAP,"单树逐模块入口")+" · "+
      relative_doc_link(origin,"docs/reference/asset-migration-inventory.generated.md","全私有元数据库存")+" · "+
      relative_doc_link(origin,"docs/reference/math-asset-index.generated.json","全部HAND元数据及机器索引"),"",
      "## "+str(len(pdfs))+"件现存 PDF","",
      "article/ 本身没有原始 PDF。硕士论文原 PDF 仍未找到，source-faithful 与 candidate-corrected 仍分别保留。"
      "tmp/pdfs 和 work/thesis-latex 下3件 PDF 明列为项目渲染/检查材料，不充当缺失硕士原件。","",
      "| 原路径 | 字节 / SHA256 | 现有SOURCE_ID记录 | 角色 |","| --- | --- | --- | --- |"]
    for d in pdfs:
        b=d.get("binding") or {}
        lines+=["| "+relative_doc_link(origin,d["path"],d["path"])+" | "+str(b.get("bytes"))+" / `"+str(b.get("sha256"))+"` | "+
                (", ".join(d.get("recorded_source_ids",[])) or "未建立当前SOURCE_ID绑定")+" | "+d.get("role","DEBT_SOURCE_MISSING")+" |"]
    lines+=["","## "+str(len(natural))+"件历史自然论证原稿："+str(len(natural_groups))+"组不同字节","",
       "保留作者稿、独立重构、分卷和冻结副本的全部原路径。标题中的 complete/proof 是原作者标题，不是本轮完整性裁决。"
       "部分源先行文稿刻意没有 Lean 符号；未能精确绑定到当前模块的缺口保留，不靠文件名猜测。","",
       "| 原标题/原路径 | SHA256 | 原 canonical 字节/路径关联数 | 当前模块导航关联数 |",
       "| --- | --- | ---: | ---: |"]
    for d in natural:
        title=(d.get("headings") or [{}])[0].get("text",d["path"])
        lines+=["| "+relative_doc_link(origin,d["path"],title)+" — "+d["path"]+" | `"+str((d.get("binding") or {}).get("sha256"))+
                "` | "+str(len(d["canonical_record_keys"]))+" | "+str(len({x["module"] for x in d["module_navigation_links"]}))+" |"]
    lines+=["","## 原样重复/冻结别名","",
       "只记录 byte equality；没有删原件、合并现有 ID、改写旧引用或宣称来源版本等价。",""]
    for group in nav["same_byte_alias_groups"]:
        lines+=["### SHA256 "+group["sha256"],""]
        lines+=["- "+relative_doc_link(origin,p,p) for p in group["paths"]]
        lines+=[""]
    history=nav["historical_handoff_metadata"]
    lines+=["## Research/Handoffs：完整元数据入口","",
       "当前实际 "+str(len(history))+" 个 Markdown 文件均在配套 JSON 的 "
       "`migration_navigation.source_document_navigation.historical_handoff_metadata` 中逐路径保留，"
       "其中 "+str(sum(bool(h["canonical_record_keys"]) for h in history))+" 个被现有 canonical 记录精确引用。"
       "这里只核路径/体积/原记录地址，未读取未选定的 HAND 内容，也不把它们自动算作完整自然证明。","",
       "每个有直接原记录关系的模块相邻页给出实际 HAND 原链接；其余元数据入口保留原位置待进一步归属。","",
       "## 仍未支付的来源事项","",
       "- 原始硕士 PDF、所缺原文页及部分 SOURCE_ID 对齐继续欠账；不由 OCR、修订稿或项目渲染补位。",
       "- 后见 Wen1 PDF 的存在不解除原分类外部债；LF PDF 的字节复核不替代独立逐页核验。",
       "- 自然稿的完整论证范围、部分未映射原 S、具体 current FQN 与已付资格，仍由原证据及 Main 认证链管理。",""]
    lines+=render_appendix_section(index,origin)
    return "\n".join(lines).encode("utf-8")

def validate_documentation(index, raw):
    expected={}
    for module in index["modules"]:
        info=module["documentation"]
        if info["role"]!="MATHEMATICAL_DECLARATION_SOURCE":continue
        path=module["proof_note"]["path"]
        if path not in raw:raise MigrationError("MATHEMATICAL_ADJACENT_ENTRY_MISSING:"+path)
        if path in PRESERVED_NOTE_BINDINGS:
            preserved=PRESERVED_NOTE_BINDINGS[path]
            if sha256(raw[path])!=preserved["note_sha256"] or module["path"]!=preserved["source_path"] or module["source_sha256"]!=preserved["source_sha256"]:
                raise MigrationError("PRESERVED_NATURAL_NOTE_OR_SOURCE_CHANGED:"+path)
        elif info["note_kind"]=="SOURCE_AND_PROOF_DEBT_NAVIGATION":
            expected[path]=render_module_debt_note(index,module)
        else:raise MigrationError("UNCLASSIFIED_ADJACENT_NOTE_CANNOT_SATISFY_COVERAGE:"+path)
    expected[TREE_SOURCE_MAP]=render_tree_source_map(index)
    expected[SOURCE_MATERIAL_MAP]=render_source_material_map(index)
    for path,value in expected.items():
        if raw.get(path)!=value:raise MigrationError("DERIVED_DOCUMENTATION_STALE:"+path)
    return {"schema":"MATHEMATICAL_DOCUMENTATION_COVERAGE_V1","status":"PASS","module_denominator":len(index["modules"]),
            "coverage":index["migration_navigation"]["documentation_summary"],"unorganized_items":[],
            "checked_derived_page_count":len(expected),"discharged_mathematical_obligations":[],
            "qualification":"Complete current source/navigation coverage, not complete mathematical proof certification."}

def validate_current_documentation(root):
    """Read-only installed-source and complete navigation gate; no launches."""
    import math_asset_index as navigation
    builder=navigation.IndexBuilder(root);index=builder.build();builder.verify_unchanged()
    for path,expected in [(navigation.OUTPUTS[0],navigation.json_bytes(index)),
                          (navigation.OUTPUTS[1],navigation.render_markdown(index))]:
        if checked_path(root,path).read_bytes()!=expected:raise MigrationError("GENERATED_INDEX_NOT_CURRENT:"+path)
    raw=dict(builder.raw)
    for path in (TREE_SOURCE_MAP,SOURCE_MATERIAL_MAP):raw[path]=checked_path(root,path).read_bytes()
    missing=set(SOURCE_FILES)-set(raw)
    if missing:raise MigrationError("SELECTED_HISTORICAL_SOURCE_MISSING:"+sorted(missing)[0])
    result=validate_documentation(index,raw)
    by_module={}
    for d in index["lexical_declaration_candidates"]:
        by_module.setdefault(d["module"],[]).append({"candidate_fqn":d["candidate_fqn"],"line":d["line"],"kind":d["kind"],
                                                     "canonical_record_keys":d["canonical_record_keys"]})
    result["module_inventory"]=[]
    for m in index["modules"]:
        info=m["documentation"];note=m["proof_note"]["path"]
        result["module_inventory"].append({"module":m["module"],"path":m["path"],"sha256":m["source_sha256"],
            "bytes":m["source_bytes"],"role":info["role"],"documentation_entry":bind(root,info["entry_path"]),
            "proof_note":bind(root,note) if note in raw else None,"source_statement_record_keys":info["source_statement_record_keys"],
            "declared_name_locations":by_module.get(m["module"],[]),"parents":m["parents"],"consumers":m["consumers"],
            "mathematical_debt":info["specific_unpaid_details"]})
    result["input_bindings"]=index["source_bindings"]
    result["installed_index_bindings"]=[bind(root,p) for p in navigation.OUTPUTS]
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan")
    parser.add_argument("--check-navigation",action="store_true")
    parser.add_argument("--candidate-root")
    parser.add_argument("--installed",action="store_true")
    args=parser.parse_args(argv)
    root=Path(__file__).resolve().parents[1]
    try:
        if args.check_navigation:
            result=validate_current_documentation(root)
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0
        if not args.plan:raise MigrationError("PLAN_OR_CHECK_NAVIGATION_REQUIRED")
        plan=json.loads(checked_path(root,args.plan).read_text(encoding="utf-8"))
        result=validate_plan(root,plan,candidate_root=checked_path(root,args.candidate_root) if args.candidate_root else None,
                             installed=args.installed)
    except (MigrationError,OSError,ValueError) as error:
        print(json.dumps({"status":"FAIL","reason":str(error)},ensure_ascii=False));return 1
    print(json.dumps(result,ensure_ascii=False,indent=2));return 0

if __name__=="__main__":
    raise SystemExit(main())
