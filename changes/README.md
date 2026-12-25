# Changelog entries for the next release

A pull request with a user-visible change adds **one file** here, instead of editing `CHANGELOG.md`:

```
changes/<section>/<short-name>.md
```

`<section>` is one of `breaking`, `added`, `changed`, `deprecated`, `removed`, `fixed`, `security` (the release
section lists them in that order). `<short-name>` is anything unique, such as the branch name. The file holds the
entry exactly as it should read in the changelog: a Markdown list item starting with `- `, continuation lines
indented two spaces, no heading.

```markdown
- `networkPolicy.clearancePeers` in the agent and observer charts: NetworkPolicy peers added to the egress rule to
  the core. Default empty: the policies render as before.
```

A breaking change also needs its note in [docs/upgrade/notes-by-release.md](../docs/upgrade/notes-by-release.md), and a deprecation its row in
[docs/deprecations.md](../docs/deprecations.md), in the same pull request.

Why files and not `## [Unreleased]`: pull requests that each add their own file never touch the same lines, so
they merge in any order without conflicts, and an entry cannot land in an already released section when an older
branch merges.

- `go run ./tools/changelog` checks these files and prints the section the next release will get.
- The release PR runs `go run ./tools/changelog -release X.Y.Z`, which writes `## [X.Y.Z] - <today, UTC>` into
  `CHANGELOG.md` and deletes the files it used. This README stays.
  It refuses a patch version (`X.Y.Z` with `Z` above 0) unless every entry is in `fixed` or `security`: anything else
  makes the next release a minor ([ADR 0007](../docs/adr/0007-semantic-versioning-while-0x.md)).
- CI (`go test ./internal/release/`) fails when a file here is malformed or when `CHANGELOG.md` has entries under
  `## [Unreleased]`; the release workflow refuses a tag while entries are still waiting here.
