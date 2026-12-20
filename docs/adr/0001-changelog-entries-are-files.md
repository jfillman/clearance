---
summary: "Decision: each pull request adds its changelog entry as one file under changes/, so parallel pull requests no longer conflict."
brief: >-
  Pull requests used to add a line under Unreleased in CHANGELOG.md, so parallel pull requests conflicted and an
  old branch merged after a release could write into a section that had already shipped. The decision is that a
  pull request adds its entry as one file, changes/section/short-name.md, where the section is one of breaking,
  added, changed, deprecated, removed, fixed or security. The file holds the entry as it should read. Nobody
  edits CHANGELOG.md or the Unreleased heading in a feature pull request, and a test enforces it. The release PR
  generates the version's section from the waiting files and deletes them.
audience: [author]
depth: 3
component: overview
---

# 0001. Changelog entries are one file per change

## Status

Accepted

## Date

2026-12-15

## Context

Every pull request with a user-visible change used to add a line under `## [Unreleased]` in `CHANGELOG.md`. Parallel
pull requests edited the same lines and conflicted. An older branch merged after a release could also drop its entry
into a section that had already shipped, silently rewriting that release's notes.

## Decision

A pull request adds its entry as one file, `changes/<section>/<short-name>.md`, where `<section>` is one of
`breaking`, `added`, `changed`, `deprecated`, `removed`, `fixed`, `security`. The file holds the entry exactly as it
should read, as a Markdown list item. Nobody edits `CHANGELOG.md` or writes under `## [Unreleased]` in a feature PR.

At release, `go run ./tools/changelog -release X.Y.Z` writes the version's section into `CHANGELOG.md` and deletes
the entries it used. `go run ./tools/changelog` with no flag checks the files and prints the section the next release
would get.

Implemented by `changes/README.md`, `tools/changelog/main.go`, `internal/release/fragments.go`, and described for
maintainers in `docs/releasing.md` and for contributors in `CONTRIBUTING.md` and `CLAUDE.md`.

## Consequences

- Pull requests never touch the same lines, so they merge in any order.
- `go test ./internal/release/` fails on a malformed entry or on any entry under `## [Unreleased]`.
- The `changelog-frozen` job in `.github/workflows/go.yaml` runs `TestReleasedSectionsMatchTheirTags`
  (`internal/release/frozen_test.go`): a released section must read as it did at its tag. This needs full history and
  tags, so the job checks out with `fetch-depth: 0`.
- The release workflow refuses a tag while entries are still waiting in `changes/`.
- A release PR is the only change that edits `CHANGELOG.md`.
