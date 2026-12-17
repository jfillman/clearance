- The Kubernetes audit collector counts the writes that the API server's audit policy recorded without their content (Beta).
  A namespace added to the collector's values and not to the audit policy is recorded at `Metadata`: who and when, with no before
  and after, and a routine controller there can be reported as out-of-band.
  `clearance_observe_undetailed_writes_total{object_namespace}` counts such writes in the protected namespaces and the Argo CD namespace
  (`--detail-namespaces`, `CLEARANCE_OBSERVE_DETAIL_NAMESPACES`; the chart sets it, and renders no other change).
  `observe-k8s policy check --namespaces a,b <file>` fails, and names the namespace, when a policy file would do this, so an
  installer's CI can catch it. The other governed namespaces (`rules.extraGovernedNamespaces`, default `kube-system`) are not
  judged; the documentation now says what is missing there and that rendering them too costs audit volume. See
  [The audit policy](docs/observe-k8s.md#the-audit-policy).
