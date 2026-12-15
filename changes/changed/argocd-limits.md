- Security: the agent chart's admission policies gain `clearance-argocd-limits` and its binding (named with the
  product-domain suffix like the others; no param; Warn or Deny with `gate.enforce`). In a namespace labelled
  protected, Argo CD's application controller may no longer write any subresource (`scale`, `status`, ...), nor
  create, update or delete Endpoints or EndpointSlices, and it may not remove the protected label from a Namespace.
  Endpoints kept in Git in a protected namespace are refused; to unprotect a namespace a person removes the label by
  hand first, then the Git change is merged (docs/gate.md). The control plane, an HPA and people are not matched.
