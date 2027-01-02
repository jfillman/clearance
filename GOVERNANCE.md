# Governance

Clearance is maintained by James Fillman (`jfillman`), who decides what is merged and released.

## How changes are made

Every change, including the maintainer's, goes through a pull request. `main` cannot be force-pushed or deleted. A
pull request merges only when the required checks pass:

- build and tests (`go`, `web-ui`, `agentgateway-conformance`);
- chart rendering and installation (`render`, `install`);
- the documentation (`docs`), and no change to a released changelog section (`changelog-frozen`);
- sign-off of every commit under the Developer Certificate of Origin (`dco`);
- GitHub Actions pinned by commit SHA (`actions-pinned`).

## How changes are reviewed

Much of the code is written with AI assistance. Today pull requests are reviewed by automated reviewers and by the
maintainer, and there is no second human reviewer.

We are looking for a second maintainer. When one joins, every pull request will need an approving review from a
maintainer who did not write it, and this file will say so. Until then the rules do not require an approval,
because GitHub does not let an author approve their own pull request.

## Releases

Releases are tagged by the maintainer from `main` after CI is green. A patch release of an older minor version can come from a
protected `release/X.Y` branch ([how](docs/releasing.md)); its fixes land on `main` first. Images and charts are signed, and each release
has an SBOM and a changelog entry. See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Becoming a maintainer

Sustained, reviewed contributions are the way in. If you are interested, say so in an issue. A maintainer can
approve and merge pull requests; maintainers are listed in [`.github/CODEOWNERS`](.github/CODEOWNERS).

## Decisions

Design questions are discussed in issues. The maintainer decides and records the reason in the issue or in
[CHANGELOG.md](CHANGELOG.md).

## Open source and Clearance Cloud

What stays open source, and the promise about it, is in the [README](README.md#open-source-and-clearance-cloud).
