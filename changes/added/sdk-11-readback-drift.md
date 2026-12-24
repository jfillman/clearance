- Readback for CLI kinds (SDK-11, experimental; [cli-gate.md](docs/cli-gate.md#readback-and-drift-sdk-11-experimental)),
  first part: the comparison a CLI gate makes after an apply, which folds the pre-apply inventory and every change
  recorded applied on the target in chain order, at item and field level, and classifies each difference as
  `digest-mismatch` (this change's own items) or `untraced-apply` (a difference no cleared change explains); and the
  core's read of a target's applied changes, `GET /v1/clearances?target=<scope>/<environment>&applied=true&since=&until=`
  (D-12), for a registered provider, backed by a partial index on the Postgres store built in the background. The
  pack field, `valueDigests`, `gate.yaml` `readback` and `clearance gate drift` follow.
