- `clearance gate report` and `clearance gate run` (readback, experimental): a field the cleared description holds as
  `present` is compared by presence only, also when `gate.yaml` does not list it under `sensitive`. Before, a
  `digest-mismatch` exception about such a field could be computed over the digest of its value. Keep listing every secret
  field under `sensitive`: an `untraced-apply` or a `drift` exception still rests on that list.
