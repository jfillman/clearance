- **The Go module path is `clearancehq.dev/clearance`; it was `github.com/jfillman/clearance`.** This concerns a Go program that
  imports `client`, `pkg/issuerkeys`, `pkg/syncverify`, `sdk/gate`, `sdk/gate/gatetest` or `providers/argocd/crd`, and whoever
  installs a command with `go install`. Change the path in `go.mod`, in the imports and in the command; the packages are the same.
  The new path works from this release on, and the old path up to the release before it
  ([upgrade note](docs/upgrade/notes-by-release.md#go-module-path)).
