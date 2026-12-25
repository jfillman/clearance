- `clearance gate drift` (experimental) no longer reports a cleared change as drift when the runner's clock and the core's are up
  to 10 minutes apart: it orders the applied changes by their record number. `clearance gate report` no longer files an
  `untraced-apply` exception for that reason. When something differs, `drift` now waits 30 seconds for an apply that is not
  reported yet; the wait needs 40 seconds of `--timeout`. A hand edit that `drift` reads and a cleared apply then overwrites is
  now reported. `hold` and the first `drift` run now read the applied changes too. After a restore of the core, delete the
  baseline once you have looked at the target ([docs](docs/cli-gate.md#readback-and-drift-sdk-11-experimental)) (#679).
