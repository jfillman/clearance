- **If your values file for any of the five charts holds a name the chart does not have, or a value of the wrong type,
  you must correct it before you upgrade: the chart now refuses it.** Until now a misspelt name, such as
  `core.replicaz`, was ignored in silence, so a setting you meant to turn on could be off. Each chart's
  `values.schema.json` now names every setting with its type, and Helm names the one it refuses. Maps whose keys are
  yours (labels, annotations, node selectors, resources, Kubernetes objects such as `extraEnv`) stay open, and so does
  `global`. The clearance chart's reserved settings `signing.kms` and `gate.requireVerifiedApplyPath` are removed,
  and are refused even when empty, so `helm upgrade --reuse-values` is refused too: use `--reset-then-reuse-values`,
  or pass your values file. [How to check before you upgrade](docs/upgrade/notes-by-release.md#chart-refuses-unknown)
