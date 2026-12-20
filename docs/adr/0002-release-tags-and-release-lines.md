---
summary: "Decision: a maintainer tags a release after its release PR merges and the workflow checks the tag; older minors patch from release branches."
brief: >-
  A tag that disagrees with the code it names, or sits on an unreviewed commit, would publish something nobody
  approved. A release is a vX.Y.Z tag pushed by a maintainer after a release PR merges and main's CI is green;
  the release PR changes only the version files, the changelog and changes/. The release workflow checks that
  the tag equals the VERSION file, that the changelog has the section, and that the commit is an ancestor of
  origin/main (a patch from a release/X.Y branch is checked against that branch instead), then reruns main's gates before pushing any image or chart. A patch release for an older minor
  may be cut from a protected release/X.Y branch covered by the same rulesets as main; fixes land on main first
  and are cherry-picked.
audience: [author]
depth: 3
component: install
---

# 0002. Release tags and release lines

## Status

Accepted

## Date

2026-12-15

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
