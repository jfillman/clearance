- The table of deprecated items now lists two chart values that their charts already called deprecated: the `clearance`
  chart's `ledger.existingSecret` and a string `ledger.key` (`D-ledger-values`, use `ledger.key.existingSecret` and
  `ledger.key.item`), and the `clearance-observe-k8s` chart's `rules.argoControllerSubject` (`D-argo-controller-subject`,
  use `argocd.applicationControllerServiceAccount`). Both still work. Each is removed with the chart's next major version,
  and not before 2027-02-27 and 2027-03-13 ([deprecations](docs/deprecations.md)).
