# Incremental Lake: build one affected proof module

This is the portable core of the FinitePGroupLab workflow: keep proofs in small
importable modules, identify the affected local import cone, and ask Lake to
build the leaf or consumer you actually need. The header scanner comes from
the lab's build-input manifest; the standalone planner and CLI do not depend
on the lab's coordinator. Lake's incremental build machinery, not this script,
decides which artifacts really need rebuilding.

Requires Python 3.9+ and a `lake` executable on PATH. Run at the root of a
Lean project, or supply `--root`. Replace the example module names with actual
sources in your project.

```sh
python scripts/incremental_lake.py plan MyProject.Proof.Consumer --changed MyProject.Proof.Leaf
python scripts/incremental_lake.py build MyProject.Proof.Consumer
python -m unittest discover -s scripts -p test_incremental_lake.py
```

- **Plan** reads local import headers. It prints local dependencies first,
  imports outside the inventory, and the changed modules and reverse
  dependents that fall inside this target's cone. Repeat `--changed`,
  `--source-dir`, or `--namespace` when needed. By default it scans the target's
  top-level namespace in the project root. For custom source directories,
  pass each one explicitly. The plan is advisory: external packages, generated
  modules and custom Lake facets are not expanded. This is not a declaration
  or proof-term dependency graph.
- **Build** asks Lake for exactly `lake build +MyProject.Proof.Consumer`,
  with no fallback to the default project target. Lake still checks that
  target's dependencies. The wrapper preserves Lake's exit code and
  serializes its own builds per checkout. It does not lock external Lake/IDE
  clients, cap memory or govern the number of jobs Lake runs internally. If a
  forced termination leaves `.lake/incremental-lake.lock`, remove the empty
  directory only after verifying that neither that wrapper nor its child
  Lake is still running.
- A successful local build is not a claim of independent mathematical
  certification. No cache is shared across toolchains by this wrapper; no
  private receipts are accepted as a substitute for invoking Lake. The lab's
  heavier evidence reuse, process supervision and audit data are not part of
  this release.

## Verified on a real Lake project

On Windows, a clean two-module test built the required parent and consumer
without touching an unrelated, intentionally broken module. Building the
same target unchanged preserved the consumer artifact timestamp. Changing
the parent changed its artifact hash and rebuilt the consumer. This checks
target selection and reuse, not a speedup claim for large Mathlib projects.
