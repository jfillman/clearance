- `clearance gate report`, `clearance gate run` and `clearance gate drift` (readback, experimental): an `untraced-apply` or a
  `drift` exception no longer carries a digest of a field that no cleared change declares with one. Such a field can be a
  secret that `gate.yaml` does not list under `sensitive`. The value is still compared on the runner, and a changed one is
  still reported with its address: the exception says `its value differs`. The digests in the files under `--dir` stay (#735).
