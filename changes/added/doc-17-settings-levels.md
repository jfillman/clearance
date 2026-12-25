- Docs: [Which settings matter, and when](docs/install/settings.md) puts the chart's settings in four levels: six settings to
  install, a few before production, one row for each optional feature, and four lists with every setting. The lists are
  generated from the chart's `values.yaml`; CI fails when a setting has no level or no text, or when a listed default is not
  the chart's. A second values file to copy, `docs/examples/argocd/values/clearance-production-values.yaml`, holds what to add
  before production. The comments in the chart's `values.yaml` now carry each key's level; no value changed.
