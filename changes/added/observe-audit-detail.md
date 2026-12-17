- `observe-k8s policy check --namespaces a,b <file>` (Beta) fails, and names the namespace, when an audit policy would record
  writes there without their content (below `Request`), so an installer's CI can catch a namespace that was added to the
  collector and not to the API server's policy. **The documentation was too narrow:** render the policy with every namespace the
  rule set governs, which is `protectedNamespaces`, the Argo CD namespace and `rules.extraGovernedNamespaces` (default
  `kube-system`), not only the protected ones. Writes in a governed namespace the policy leaves out carry no before and after,
  and a routine controller there can be reported as out-of-band. See
  [The audit policy](docs/observe-k8s.md#the-audit-policy).
