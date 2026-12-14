# P09 · Sharp one-round widths for a discrete stress divergence

Yuqi Feng · [Zenodo 10.5281/zenodo.25197027](https://doi.org/10.5281/zenodo.25197027)

**[Read the paper (PDF)](R3_one_round.pdf) · [Download the manuscript and Lean project (ZIP)](R3_one_round_Zenodo.zip)**

For the specified periodic Fourier collocation map with positive
viscosity, exact one-round evaluation near rest with as many nonlinear
blocks as grid points requires input width at least five and total
input-plus-return width at least eight. Five inputs and three returns
attain both bounds. This is an information bound for this discrete
interface, not a general claim about fluid solvers or their speed.

Lean entry file: `formal/R3.lean`.

Related: [P11, sharp error bounds for one-round approximation](../P11-one-round-stress-divergence-error-bounds/README.md).

## Reproduction and status

Use the instructions and pinned dependencies inside the ZIP. Its PDF is
byte-identical to the paper linked above. The [SHA-256 list](../../releases/preprints.json)
identifies both files. The Zenodo record specifies CC BY 4.0; see the
archive for any additional notices.

This is a mirror of a public preprint, not an entry in the
[formal theorem register](../../releases/results.json).
Automated checking does not constitute human peer review.
