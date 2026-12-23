---
summary: "Clearance gates its own pull requests in Warn: a neutral self-gate check from the base branch's workflow, reading the pull request as data."
brief: >-
  Clearance's own pull requests are tiered by Clearance's own core, as a check named self-gate whose conclusion
  is always neutral. The workflow uses pull_request_target so the base branch's copy of the workflow, policy and
  binary judge the pull request, never the pull request's own. It checks out only the base branch and reads the pull
  request's paths, commits and reviews through the GitHub API as data. It uses no repository secrets and a token
  limited to reading plus writing the check. It stays Warn only; making it a required check is a later, separate
  decision taken from a month of recorded results.
audience: [author, audit]
depth: 3
component: trust
ids: [AN-4, AN-5]
---

# 0011. Clearance gates its own pull requests in Warn

## Status

Accepted

## Date

2026-12-20

## Context

A project that sells change assurance should run it on its own changes. Two forces shape how. A gate that the change under
review can influence proves nothing: a plain `pull_request` workflow runs the pull request's own copy of the workflow file,
so a pull request could edit the workflow, the policy or the binary that judges it. And a new gate has no record of its false
positives, so blocking merges on it from day one would risk stopping all work on a check nobody has measured.

Alternatives considered: `pull_request` (judged by its own copy: rejected); a `workflow_run` pair (the same trust property
with two workflows and an artifact hand-off; more moving parts for no gain); a required check from the start (no data yet).

## Decision

Pull requests are gated in **Warn** only, by `.github/workflows/self-gate.yaml`:

- The trigger is `pull_request_target`, which runs the base branch's copy. The workflow checks out `github.sha` (the base
  tip) and nothing else, and never checks out, builds or runs the pull request's code.
- The pull request is **data**. Its paths, commits (for `Co-Authored-By:` trailers), reviews and check runs are read through
  the GitHub API (`tools/selfgate/collect.sh`) into files and parsed by `tools/selfgate`. Titles, trailers, branch and file
  names are untrusted: they are cleaned before they reach the check text and never interpolated into a `run:` script.
- The core is built from the base checkout and installed in a throwaway kind cluster, as the `install` job of `chart.yaml`
  does. The tiers come from `.github/clearance/policy.yaml` on the base branch.
- **No repository secrets.** The job token is `contents: read`, `pull-requests: read`, `checks: write`; workflow-level
  permissions are empty; nothing is cached. It touches no cluster or service outside the runner.
- The check is named `self-gate` and its conclusion is always `neutral`; a stage that fails yields a neutral "no decision"
  check. The evidence packet is uploaded as an artifact that `clearance verify` checks offline.
- Whether `self-gate` becomes a required check is **a later decision**, made by the maintainers from the month of results the
  Warn period records. Until then no ruleset may name it.

Described for readers in [the self-gate](../self-gate.md).

## Consequences

- A pull request that edits the workflow, the helper or the policy is judged by `main`'s copy; the new copy takes effect
  after it merges. The edit is itself tier 3 under the policy, so the check shows it.
- The gate cannot be steered by the change it judges, at the cost of a trigger that can only be tried on `main`: a change to
  the workflow is verified after merge, by a test pull request, and `tools/selfgate/gate.sh` runs the same gate locally.
- Any later change to this workflow must keep: base-branch checkout only, the pull request read as data, no secrets, a
  neutral conclusion. Loosening one of them needs a new record that supersedes this one.
- Known limits, recorded in the page: the author is what the commit trailers claim; the other checks are usually still
  running when the gate runs; Dependabot runs get a read-only token and so no check; a human's login is kept in the bundle
  beside the packet, not inside the packet.
