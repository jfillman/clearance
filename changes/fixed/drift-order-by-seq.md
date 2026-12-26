- `clearance gate drift` (experimental) no longer reports a cleared change as drift when the runner's clock and the core's differ:
  it orders the applied changes by the core's record number and time. This also works after the core is restored from a
  backup. `clearance gate report` no longer files an `untraced-apply` exception for that reason. When something differs,
  `drift` now waits 30 seconds for an apply that is not reported yet; the wait needs 40 seconds of `--timeout`. A hand edit
  that `drift` reads and a cleared apply then overwrites is now reported. `hold` and the first `drift` run now read the
  applied changes too, with the same right as `report`. Without it `hold` warns and goes on, and the first `drift` run exits 1
  and writes no baseline. [The docs](docs/cli-gate.md#readback-and-drift-sdk-11-experimental) name two cases in which a
  change can still be left out (#679).
