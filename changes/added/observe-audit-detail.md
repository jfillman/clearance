- The Kubernetes audit collector says when the API server's audit policy records a protected namespace without its content (Beta).
  A namespace added to the collector's values and not to the audit policy is recorded at `Metadata`: who and when, with no before
  and after, and a routine controller there can be reported as out-of-band.
  `clearance_observe_undetailed_writes_total{object_namespace}` counts such writes in the protected namespaces and the Argo CD namespace
  (`--detail-namespaces`, `CLEARANCE_OBSERVE_DETAIL_NAMESPACES`; the chart sets it, and renders no other change), and the gauge
  `clearance_observe_audit_detail_missing{object_namespace}` is 1 while the policy mirror misses the namespace or such a write arrived
  in the last hour. The collector logs a warning with the fix when a gap opens, and a line when it is over. With
  `alerts.auditDetail.enabled` (default `false`; needs `alerts.enabled`) the chart adds the warning
  `ClearanceObserveAuditDetailMissing` (15 minutes). **After the upgrade an install with such a gap starts to log it**: render the
  policy with the namespace in it. The health record does not change.
  `observe-k8s policy check --namespaces a,b <file>` fails, and names the namespace, when a policy file would do this, so an
  installer's CI can catch it. The other governed namespaces (`rules.extraGovernedNamespaces`, default `kube-system`) are not
  judged; the documentation now says what is missing there and that rendering them too costs audit volume. See
  [The audit policy](docs/observe-k8s.md#the-audit-policy).
