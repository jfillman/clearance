- Charts `clearance-argocd-agent`, `clearance-observe-k8s` and `clearance-observe-aws`: an empty address or port list in the network
  policy is refused. It rendered a rule that **allowed every address** (or port). It concerns an install with
  `networkPolicy.enabled: true` where `apiServerCIDRs`, `controlPlaneCIDRs` or `clearancePorts` is empty, or both `clearanceCIDRs`
  and `clearancePeers` are. **Before the upgrade:** set the lists; every address is `[0.0.0.0/0]`, and `::/0` for IPv6. **On
  Cilium** addresses do not match the cluster's nodes and pods: read the note first. If you did not, the chart does not render:
  `helm upgrade` or the Argo CD sync stops with a message that names the list, and what runs stays as it is
  ([upgrade note](docs/upgrade/notes-by-release.md#empty-address-lists), [#794](https://github.com/jfillman/clearance/issues/794)).
