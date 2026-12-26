- `clearance gate drift`, `clearance gate report` and `clearance gate run` (readback, experimental): the baseline and the
  inventory under `--dir` now name the kind, scope and environment they are of. `drift` on a baseline of another kind or
  target exits 2, names both, does not read the target and writes nothing. Before, it reported drift that was none and
  replaced the baseline. `report` with an inventory of another kind records the outcome, compares nothing and exits 1; the readback is
  on record as failed with `inventory-missing`. Files of an older gate are used as before (#743).
