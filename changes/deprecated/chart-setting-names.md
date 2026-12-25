- **Many chart settings have new names**, in the clearance, agent and observer charts: for example `audience` is now
  `auth.workload.audience`, `signing` is `token.signingKey` and `route` is `openshiftRoutes`. You do not have to change
  anything to upgrade: each old name works until the next major version of its chart, and the chart's notes list the ones
  you use. Upgrade before you rename, because older charts refuse the new names.
  [The whole list](docs/upgrade/notes-by-release.md#setting-names)
