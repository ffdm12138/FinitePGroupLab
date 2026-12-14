# P11 · A sharp error bound for one-round approximation of a discrete stress divergence

Yuqi Feng · [Zenodo 10.5281/zenodo.25199143](https://doi.org/10.5281/zenodo.25199143)

**[Read the paper (PDF)](R3_uniform_error.pdf) · [Download the manuscript and Lean project (ZIP)](R3_uniform_error_Zenodo.zip)**

On a fixed periodic grid with one nonlinear block per site, three real
inputs and three returns per block suffice for uniform error O(ν²) in
the specified stress divergence. A seventh channel cannot improve that
order: error o(ν²) is impossible if the common input rank bound is less
than five or if the input and return bounds sum to less than eight.
On the paper’s specified signal layer the sharp relative order is
(ν/s)² for 0 < ν ≤ s ≤ 1. The constants may depend on the grid and
the input ball. These are approximation bounds, not timings.

Related: [P09, exact one-round widths](../P09-one-round-stress-divergence/README.md).

Lean entry file: `formal/R3.lean`.

## Reproduction and status

Use the instructions and pinned dependencies inside the ZIP. Its PDF is
byte-identical to the paper linked above. The [SHA-256 list](../../releases/preprints.json)
identifies both files. The Zenodo record specifies CC BY 4.0; see the
archive for any additional notices.

This is a mirror of a public preprint, not an entry in the
[formal theorem register](../../releases/results.json).
Automated checking does not constitute human peer review.
