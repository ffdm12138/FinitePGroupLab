# P48: Recovering weak acoustic pressure from velocity samples and cell fluxes

Yuqi Feng | [Version 1.0 (GitHub prerelease)](https://github.com/ffdm12138/FinitePGroupLab/releases/tag/p48-preprint-v1.0)

**[Read the paper (PDF)](WP2_weak_pressure.pdf) | [Download the Lean reproducibility package (ZIP)](WP2_weak_pressure_Zenodo.zip)**

In a specified periodic linear acoustic problem, local velocity point samples recover one weak-pressure value to the stated tolerance exactly above a finite linear-program threshold. Exact signed net fluxes provide different information: one half-cell flux or three full-cell fluxes suffice, while two full-cell readings fail in the stated amplitude regime, even with adaptive choice. These are supplied integrals, not point-data interpolants. The result does not address entire-solver evolution or cost.

The ZIP contains the paper, LaTeX source, a Lean 4 project pinned to Mathlib, an independent specification, verification and replay records for eleven statements, and separate rational checks of five examples. The standalone PDF is byte-identical to the archived copy. See the [SHA-256 list](../../releases/preprints.json).

This preprint does not change the formal theorem registry, and automated proof checking does not constitute human peer review.
