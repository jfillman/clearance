- Argo CD plugin: a sync that runs no hooks now waits for the approval too. Self-heal at a gitops revision that Argo CD had already synced,
  and `argocd app sync --strategy apply`, skipped the PreSync wait Job, so they could apply a render whose change was still held, unless the
  admission policy was in Deny. A render can change at the same gitops revision when, for example, its chart is on a branch. A held change
  now also has an ordinary wait Job in the first wave of the sync. **Upgrade the `clearance-argocd-agent` chart before the plugin, in every
  mode** ([upgrade note](docs/upgrade/notes-by-release.md#agent-chart-before-plugin)). `CLEARANCE_WAIT_SYNC_JOB=off` on the plugin leaves
  the second Job out.
