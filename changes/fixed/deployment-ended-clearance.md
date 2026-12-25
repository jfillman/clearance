- The App's deployment protection rule rejects a commit whose clearance has ended (7 days after it was cleared, by default) when
  Clearance knows that another version runs there. The version that runs can be deployed again at any time. What runs is known
  from the deployment outcomes a workflow reports ([docs/provenance-app.md](docs/provenance-app.md),
  [upgrade note](docs/upgrade/notes-by-release.md#deployment-waits-for-every-change)).
