- The table of deprecated items now lists two chart values that their charts already called deprecated: the `clearance`
  chart's `ledger.existingSecret` and a string `ledger.key` (`D-ledger-values`, use `ledger.key.existingSecret` and
  `ledger.key.item`), and the `clearance-observe-k8s` chart's `rules.argoControllerSubject` (`D-argo-controller-subject`,
  use `argocd.applicationControllerServiceAccount`). They have been out of use since 0.60.0 and 0.69.0, and both still work.
  Each is removed with the chart's next major version, and not before 90 days after this release
  ([deprecations](docs/deprecations.md)).
