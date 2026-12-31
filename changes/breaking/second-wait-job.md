- **Argo CD plugin: upgrade the `clearance-argocd-agent` chart before the plugin image, in every mode.** A held change now has a second wait
  Job, which is no hook, and a ConfigMap that it reads. An older agent chart does not know them: with the admission policy in Deny, or the
  grant-expiry webhook enforcing, an approved change does not sync, and otherwise the agent reports both as exceptions. An AppProject with
  a `namespaceResourceWhitelist` must allow `ConfigMap` and `Job`. To roll back, take the plugin back first. `CLEARANCE_WAIT_SYNC_JOB=off` on
  the plugin leaves both objects out ([upgrade note](docs/upgrade/notes-by-release.md#agent-chart-before-plugin)).
