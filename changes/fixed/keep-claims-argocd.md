- An Argo CD sync that prunes no longer deletes the volume claims of the witness's state, the ledger and the Kubernetes
  observer's queue, for example when `ledger.enabled` goes back to `false`. They had only Helm's `keep`, which Argo CD
  respects when it deletes an Application but not when it prunes (#682).
