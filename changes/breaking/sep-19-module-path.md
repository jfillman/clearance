- **The Go module path is `clearancehq.dev/clearance` (SEP-19).** Importers replace `github.com/jfillman/clearance` with
  `clearancehq.dev/clearance` in `go.mod` and in every import (`clearancehq.dev/clearance/client`, `.../sdk/gate`,
  `.../pkg/syncverify`, and so on); nothing else changes. `go install clearancehq.dev/clearance/cmd/clearance-verify@vX.Y.Z`
  likewise. The new path resolves only from this release's tag onward (earlier tags declare the old path), so a consumer
  switches its imports when it moves to this release. The repository, images, charts and signing identity are unchanged by
  this entry. [docs/upgrade.md](docs/upgrade.md) has the note.
