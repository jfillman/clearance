- Argo CD plugin, sources mode: when the plugin packages a `file://` dependency, it moves the package into `charts/` with a rename, which
  replaces a link of that name. When a package cannot be moved and the chart still misses the dependency, the error names the package and the
  cause.
