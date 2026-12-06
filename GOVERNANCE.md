# Governance

Clearance is maintained by James Fillman (`jfillman`) and `riley-roooo`. James Fillman is the lead maintainer: he
decides what is released and settles design questions the maintainers do not agree on.

## How changes are made

Every change, including the maintainer's, goes through a pull request. `main` cannot be force-pushed or deleted. A
pull request merges only when the required checks pass:

- build and tests (`go`, `web-ui`);
- chart rendering and installation (`render`, `install`);
- sign-off of every commit under the Developer Certificate of Origin (`dco`);
- GitHub Actions pinned by commit SHA (`actions-pinned`).

## How changes are reviewed

Much of the code is written with AI assistance. Pull requests are reviewed by automated reviewers and by the
maintainers.

Every pull request needs an approving review from a maintainer who did not write it, enforced by the branch rules on
`main`. A new push after the approval needs a fresh approval.

## Releases

Releases are tagged by the lead maintainer from `main` after CI is green. Images and charts are signed, and each release
has an SBOM and a changelog entry. See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Becoming a maintainer

Sustained, reviewed contributions are the way in. If you are interested, say so in an issue. A maintainer can
approve and merge pull requests; maintainers are listed in [`.github/CODEOWNERS`](.github/CODEOWNERS).

## Decisions

Design questions are discussed in issues. The maintainers decide, the lead maintainer settles disagreements, and the
reason is recorded in the issue or in
[CHANGELOG.md](CHANGELOG.md).

## Open source and Clearance Cloud

What stays open source, and the promise about it, is in the [README](README.md#open-source-and-clearance-cloud).
