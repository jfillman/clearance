- **A GitHub deployment is answered from every change of its commit.** The App's deployment protection rule approves a run when all
  changes of the commit for the environment are cleared: one that is denied, expired, superseded, degraded or an
  exception rejects the run, and one that holds makes it wait. The comment on the run names the changes that block. To
  deploy two applications of one repository apart, give each its own GitHub environment.
  A pushed commit whose tree was already cleared for another commit is answered from that change. A Terraform plan registered
  again from another commit counts for that commit too, and only for the application, environment and cluster it was
  registered for ([docs/provenance-app.md](docs/provenance-app.md),
  [upgrade note](docs/upgrade/notes-by-release.md#deployment-waits-for-every-change)).
