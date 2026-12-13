- Changelog entries are files: a pull request adds `changes/<section>/<name>.md` instead of editing `CHANGELOG.md`, and
  the release PR runs `go run ./tools/changelog -release X.Y.Z` to write the version's section and delete the entries
  ([changes/README.md](changes/README.md)). Pull requests no longer conflict on the changelog, and an entry from a branch
  cut before a release can no longer land in the released section. A test fails on entries under `## [Unreleased]`, and
  the release workflow refuses a tag while entries are left in `changes/`. Contributor process only.
