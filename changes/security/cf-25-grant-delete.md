- `clearance-grant-writer` now matches DELETE of a ClearanceGrant: only the grant-sync agent and the cluster's
  `namespace-controller` and `generic-garbage-collector` (kube-system) may delete one. Anyone else is refused in Deny
  and warned and audited in Warn; before, deleting the active grant made the gate fail closed in Deny and went
  unrecorded in Warn. Deleting a protected namespace still completes.
