- Argo CD plugin: a sync that runs no hooks now waits for the approval too. Self-heal at a gitops revision that Argo CD had already synced,
  and `argocd app sync --strategy apply`, skipped the PreSync wait Job, so they could apply a render whose change was still held, unless the
  admission policy was in Deny. For self-heal this needs a render that changes at the same gitops revision, for example with a chart on a
  branch, and a revision that was first cleared by a change of another commit, as after an ordinary pull request. A held change
  now also has an ordinary wait Job in the first waves of the sync, and a ConfigMap that the Job reads. **Upgrade the `clearance-argocd-agent` chart before the plugin, in every
  mode** ([upgrade note](docs/upgrade/notes-by-release.md#agent-chart-before-plugin)). `CLEARANCE_WAIT_SYNC_JOB=off` on the plugin leaves
  both out.
