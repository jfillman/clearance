- The `clearance` chart no longer lets its CloudNativePG database (`cnpg.enabled`) be deleted with the release. `helm
  uninstall`, `cnpg.enabled` set back to `false`, an Argo CD prune and the deletion of the Argo CD Application now leave
  the `Cluster`, its volumes and its data; delete it by name when you mean to
  ([chart.md](docs/install/chart.md#removing-the-release-keeps-the-database)). An existing install is protected from its
  next upgrade on (#682).
