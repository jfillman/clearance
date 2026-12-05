# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue, pull request or discussion.

Use GitHub's private reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include
what you found, the version or commit, how to reproduce it, and what an attacker could do with it.

We aim to acknowledge a report within five business days and to keep you told of progress. We fix confirmed
problems in a new release, publish a GitHub security advisory (with a CVE where one applies), and credit you
unless you ask us not to. Please give us a reasonable time to release a fix before you disclose publicly.

## Supported versions

Clearance is before 1.0. Only the **latest release** receives security fixes; a fix ships in the next release and
older releases are not patched. Upgrade to the latest release to receive them. [docs/upgrade.md](docs/upgrade.md)
covers upgrading.

## Scope

This repository's core server and CLI, its Helm charts, its container images, and the Go and Python clients.
Problems in a dependency are in scope when they affect Clearance as shipped. To check that a container image,
chart or the signed image manifest is the one we published, see [docs/verify-images.md](docs/verify-images.md);
other release assets can be checked against the release's `SHA256SUMS`.

The user interface lives in [jfillman/clearance-ui](https://github.com/jfillman/clearance-ui) and has its own policy.
