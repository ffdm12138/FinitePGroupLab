# FinitePGroupLab platform source

This source-only snapshot contains the mathematics-lab software: the
coordinator and CLI, scheduler and build broker, content fingerprints and
verified artifact reuse, Lean inspection and kernel replay utilities,
certification and review workflows, Windows process/resource helpers,
bridge adapters, and tests. For a small standalone example of the build
strategy, see [Incremental Lake](../docs/incremental-lake.md).

## Start here

- `tools/coordinator/coord.py`: coordinator CLI source. The production
  entry imports pinned admission modules at startup; the source-only
  snapshot is not a standalone coordinator initialization recipe.
- `tools/coordinator/builds.py`, `build_request_queue.py`,
  `build_input_manifest.py`, and `build_reuse.py`: bounded requests,
  input identity, and conditions for reusing a prior successful result.
- `tools/coordinator/schema.sql`: schema source, not an exported database.
- `tools/coordinator/bounded_inspector.lean` and the ancestor-kernel
  tools: declaration inspection and kernel replay, not theorem assets.
- `tools/coordinator/test_*.py`: protocol and regression tests. A number
  of lab integration tests require the original corpus or frozen evidence.

Use Python 3.11+ for the coordinator. The Lean dependency versions used
by the source snapshot are recorded in `lean-toolchain` and
`lake-manifest.json`. For the Windows bridge launchers set `FPG_PYTHON`
to an absolute local Python executable. Host-specific pins and original
execution receipts are not supplied; a historical replay that cannot
validate its expected artifacts should stop, not regenerate evidence.
Do not enable old schedulers, recovery routines, or audit-packaging jobs
in a working checkout just to try the CLI.

## What the snapshot does not contain

The theorem/proof corpus, math registry and manuscripts, execution
databases, build artifacts, checkpoints, logs, large audit packages and
machine configuration are excluded. Protocol schemas and synthetic test
fixtures are included. Some compatibility and historical-admission source
code refers to the omitted corpus or records; those references are not
bundled data and cannot reproduce the lab's original state by themselves.
This is a source release, not a turnkey installation or a blanket
certification of historical jobs. P02 is maintained separately under
[its release and problem index](../problems/P02/). See the repository
[MIT license](../LICENSE).
