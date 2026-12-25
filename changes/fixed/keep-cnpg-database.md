- The `clearance` chart no longer lets its CloudNativePG database (`cnpg.enabled`) be deleted with the release. `helm
  uninstall`, `cnpg.enabled` set back to `false`, an Argo CD prune and the deletion of the Argo CD Application now leave
  the `Cluster`, its volumes and its data; delete it by name when you mean to
  ([chart.md](docs/install/chart.md#removing-the-release-keeps-the-database)). An existing install
  must first upgrade with `cnpg.enabled` unchanged: if the same upgrade turns it off, the database is still deleted
  ([notes](docs/upgrade/notes-by-release.md#0780-the-charts-database-outlives-the-release)) (#682).
