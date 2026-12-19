- `catalog-info.yaml` and the `docs/spikes/g-argo-1/` spike (plugin, manifests, scripts) are removed from the
  repository; [docs/gate.md](docs/gate.md) links the spike files at commit 50d1f93e, the last one that had them. The
  policy-bundle test fixture moves from `testdata/bundles/hangar/` to a neutral `testdata/bundles/sample/` (bundle
  `sample`, tool families `forge.*` and `anvil.*`); the golden corpus and the tests that read it use the new names with
  the same assertions. No runtime behaviour changes.
