- The table of deprecated items now lists two chart values that their charts already called deprecated: the `clearance`
  chart's `ledger.existingSecret` and a string `ledger.key` (`D-ledger-values`, use `ledger.key.existingSecret` and
  `ledger.key.item`), and the `clearance-observe-k8s` chart's `rules.argoControllerSubject` (`D-argo-controller-subject`,
  use `argocd.applicationControllerServiceAccount`). They have been out of use since 0.60.0 and 0.69.0, and both still work.
  Each is removed with the chart's next major version, and not before 2027-04-05
  ([deprecations](docs/deprecations.md)).
- The Go client's `Options.AllowUnknownFields` (`D-go-client-allow-unknown-fields`) is in the table of deprecated items. It
  has been ignored since 0.64.0: unknown response fields are tolerated by default, and `Options.StrictResponses` refuses
  them. Earliest removal: 0.84.0, and not before 2027-04-05.
- The earliest removal dates of `D-wait-job-fixed-name` (now 2027-03-17) and `D-legacy-gate-keys` (now 2027-03-24) are one and
  two days later, because the policy promises 90 days.
