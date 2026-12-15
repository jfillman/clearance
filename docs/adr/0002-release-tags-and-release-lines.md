# 0002. Release tags and release lines

## Status

Accepted

## Date

2026-12-14

## Context

A release publishes images, charts, a Python wheel and signed assets from a tag. A tag that disagrees with the code
it names, or that sits on an unreviewed commit, would publish something nobody approved. Older minor versions also
need patch releases after `main` has moved on.

## Decision

A release is a `vX.Y.Z` tag pushed by a maintainer after a release PR merges and `main`'s CI is green. A release PR
changes only `VERSION`, `clients/python/src/clearance_client/_version.py`, `CHANGELOG.md` and `changes/`.

`.github/workflows/release.yaml` runs on the tag and first checks that the tag equals `v<VERSION>`
(`tools/releasenotes -check-tag`), that the changelog has the version's section, and that the tag's commit is an
ancestor of `origin/main` (`tools/release-line.sh check-tag`). It also reruns main's gates on the tagged commit before
any image or chart is pushed.

A patch release (`Z > 0`) for an older minor may be cut from a protected `release/X.Y` branch instead. The branch
must be covered by every ruleset that protects `main`; `Z = 0` is only ever cut from `main`. Fixes land on `main`
first and are cherry-picked with `git cherry-pick -x -s`. A line tag publishes exactly its own version tags and is
not the latest release. The procedure is in `docs/releasing.md`; `tools/release-line_test.sh` tests the rules.

## Consequences

- A tag cannot name a commit that is not on a reviewed branch, or a version that disagrees with `VERSION`.
- Released changelog sections are frozen (ADR 0001), so a published version is not rewritten. A mistake in a release
  is corrected by a new version. This is the practice the frozen-section check supports; `docs/releasing.md` does not
  state a "never reuse a version" rule in those words.
- Maintainers cut tags; contributors and agents prepare the release PR and never push a tag.
