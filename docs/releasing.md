---
summary: "The maintainer procedure for cutting a release from main with a release PR and tag, and for cutting a patch release from a release branch."
brief: >-
  A release is a vX.Y.Z tag pushed by a maintainer. For a release from main, a release PR changes only VERSION,
  the Python client's version file, CHANGELOG.md and the changes directory; the changelog tool writes the
  version's section and deletes the waiting entries. After it merges and main's CI is green, the maintainer tags
  that commit and pushes the tag. The release workflow checks that the tag, VERSION and the changelog section
  agree, that no entry is left in changes, and that the commit is on main. A patch line carries patch releases
  for an older minor from a protected release/X.Y branch cut from the X.Y.0 tag; fixes land on main first and
  are cherry-picked.
audience: [author]
depth: 2
component: install
---

# Cutting a release, and a patch release line

<figure class="clr-diagram" markdown>
![Trust and signing: the release workflow signs images and charts keyless](visuals/trust.svg)
<figcaption>What a release publishes is signed by the release workflow when a maintainer pushes the tag.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Images and charts are signed in the release workflow with Sigstore keyless signing, under the workflow GitHub identity, so a maintainer pushing a tag is what produces signatures. They are verified with cosign, or offline with the release trusted_root.json and the signed images manifest matched by digest. Other things Clearance signs are the token, the grant feed, change attestations and ledger checkpoints.
</details>
</figure>

A release is a `vX.Y.Z` tag pushed by a maintainer. `.github/workflows/release.yaml` publishes it (what it publishes:
[consumers.md](consumers.md)).

## A release from main

1. A release PR changes only `VERSION`, `clients/python/src/clearance_client/_version.py`, `CHANGELOG.md` and
   `changes/`: `go run ./tools/changelog -release X.Y.Z` writes the version's section from the entries waiting in
   `changes/` and deletes them. Merged pull requests add those entries ([changes/README.md](https://github.com/jfillman/clearance/blob/main/changes/README.md)),
   and put what an upgrader has to know in [the upgrade notes by release](upgrade/notes-by-release.md).
2. After it merges and `main`'s CI is green, tag that commit `vX.Y.Z` and push the tag:
   `git fetch origin && git tag -m vX.Y.Z vX.Y.Z <sha> && git push origin vX.Y.Z`. Give the full sha. A clone that is set to
   sign tags (`tag.gpgSign`) needs the message (`-m`) and stops without it. The workflow `image-licenses` must be green too,
   on that commit or on the last one that touched its paths: it builds every image and is not a required check.
3. The workflow checks that the tag, `VERSION` and the changelog section agree, that no entry is left in `changes/`,
   and that the commit is on `main`. The
   GitHub Release becomes the latest release.

**When an image job fails after the tag** (`provider-images`: a build, a signature or its check), there is no GitHub
Release, but the tag, the `clearance` chart and the images pushed until then can already be public. If the cause has
passed (the registry or the signing service was down), re-run the failed jobs of that run, not all its jobs: they build and
sign again, and the later jobs use the new digests. Otherwise fix the cause on `main` and release a new patch version;
never move or reuse the tag.

## The docs site after a release

The published site names the release that GitHub marks as **latest**, in the install and upgrade commands and in the
links to `contract/` and `schemas/`. `docs-release.yaml` compares the two when the release workflow ends and once an
hour, and publishes the site again when they differ. To do it at once, run it by hand:
`gh workflow run docs-release.yaml`. The release the site names is in
[release.txt](https://docs.clearancehq.dev/release.txt).

- A patch release from a line is not marked latest by the workflow. If it should be what a new user installs, mark it
  latest on GitHub, and the site follows.
- Only the version comes from the release. The text comes from `main`, so a page can describe something that the
  latest release does not have yet.

## A patch release line

A release line carries patch releases (`vX.Y.Z`, `Z > 0`) for an older minor version `X.Y` after `main` has moved on.

**Cutting the line**

1. Branch `release/X.Y` from the `vX.Y.0` tag: `git branch release/X.Y vX.Y.0 && git push origin release/X.Y`.
2. The branch must be covered by the same ruleset as `main` (`clearance-baseline`). The repository owner adds
   `release/*` to that ruleset's branch targets when the first line is cut. Until then the release workflow fails the
   tag, because it reads the rules that apply to `release/X.Y` through the API and requires every ruleset that
   protects `main` to protect it too.
3. The line must carry the release-line support before its first patch tag: `tools/release-line.sh` and the
   `release.yaml` that calls it. A line cut from a tag that already contains them (any release after this change)
   has them. A line cut from an older tag does not, and its workflow refuses every tag that is not on `main`: before
   the first patch tag, open a pull request against `release/X.Y` that brings over only those two files from `main`
   (`git checkout origin/main -- tools/release-line.sh .github/workflows/release.yaml`, then check that the copied
   workflow still matches what that line builds), signed off.

**Landing a fix**

1. Land the fix on `main` first, through the usual pull request.
2. Cherry-pick it onto a branch from `release/X.Y`, recording the original commit and signing off:
   `git cherry-pick -x -s <sha>`. Open the pull request against `release/X.Y`; the same checks run.
3. A release PR for the line changes only `VERSION`, `_version.py`, `CHANGELOG.md` and `changes/`, as on `main`:
   `VERSION` is `X.Y.Z` and the changelog gets the section for `vX.Y.Z` from the `changes/` entries the cherry-picked
   fixes brought with them.
   - A line that has `tools/changelog` (cut from a tag after it was added): run `go run ./tools/changelog -release X.Y.Z`.
   - A line cut from an older tag has no such tool and its checks do not read `changes/`: write the section in
     `CHANGELOG.md` by hand, copying each entry's text under its section's heading (`breaking` is `### Breaking`, and so
     on), and delete the entry files (`git rm changes/<section>/*.md`) in the same PR. Do not bring the tool over;
     the line keeps the procedure it was cut with.
4. After the merge and a green CI on `release/X.Y`, tag the merge commit `vX.Y.Z` and push the tag, with the same commands.

**What the workflow does with a line tag**

- Accepts a tag whose commit is on `main`, or a `vX.Y.Z` tag with `Z > 0` whose commit is on a protected
  `origin/release/X.Y`. It refuses `Z = 0` off `main`, a tag on an unprotected release branch, and a tag on any other
  branch (`tools/release-line.sh`, tested by `tools/release-line_test.sh`).
- Publishes only the exact version: images and charts are pushed as `vX.Y.Z` and `X.Y.Z` and no other tag
  (no `latest`, no `X.Y`).
- Creates the GitHub Release with `--latest=false`, so the latest release stays the newest release from `main`.
- Leaves the version, `VERSION` and changelog agreement checks unchanged.
