---
summary: "How Clearance gates its own pull requests in Warn: a neutral self-gate check and an evidence bundle, from the base branch's workflow."
brief: >-
  Every pull request to this repository gets a check named self-gate, always neutral and never required, that
  shows the tier Clearance's own core gives the change, the reasons, the author and the reviewers. The workflow
  uses pull_request_target, so it runs the base branch's copy and never checks out or runs the pull request's code;
  the pull request is read through the GitHub API as data. The core is built from the base checkout and installed in
  a throwaway kind cluster. The author agent comes from Co-Authored-By trailers, the tiers from a policy file on the
  base branch, and the evidence packet is uploaded as an artifact that clearance verify checks offline. The page
  gives the limits, the cost per run and how to run the gate locally.
audience: [author, audit]
depth: 3
component: trust
ids: [AN-4]
---

# The self-gate: Clearance gates its own pull requests

Status: **Built**, in **Warn**. Every pull request to this repository gets a check named `self-gate`. The check
reports the tier Clearance's own core gives the change and why, and its conclusion is always **neutral**. It never
blocks a merge, it is not a required check, and it must not be made one while it is in Warn.

The gate is Clearance deciding about Clearance, with the same core and the same evidence chain a deployment uses. That
is the point of it: the project's own pull requests are a running example of the product, and its numbers (how many
changes reach each tier, who wrote them, who looked at them) come from the product's own records.

## What a pull request gets

- A check run named `self-gate`, neutral, whose summary lists the **tier**, the **reasons** (each changed path or
  subject, the rule that tiered it, and the tier that rule gives), the **author**, the **reviewers**, the policy it
  used, and whether the evidence bundle verified.
- An artifact named `self-gate-evidence-<pull request number>`, kept for 30 days: the **evidence bundle**.

The tiers are the gate's ([the deployment gate](gate.md)): 0 and 1 clear by policy, 2 would wait for one reviewer from
the owner group, 3 for two people. In Warn nothing waits; the summary says what would have.

## Which workflow runs: the base branch's, not the pull request's

The decision is recorded in [ADR 0011](adr/0011-clearance-gates-its-own-pull-requests-in-warn.md).

The gate must not be steerable by the pull request it judges. A plain `pull_request` workflow runs the workflow file of
the pull request's own merge commit, so a pull request could edit the workflow, the policy or the binary and receive
whatever verdict it wrote for itself.

`self-gate.yaml` uses the **`pull_request_target`** trigger instead. GitHub runs it from the base branch (the workflow
file on `main`, as of the event). The workflow:

1. checks out `github.sha`, which for this trigger is the base branch's tip, and **nothing else**; it never checks
   out, builds or runs the pull request's code;
2. reads the pull request only through the GitHub API (`tools/selfgate/collect.sh`): its number, head and base commits,
   changed files, commits, reviews and check runs, saved as JSON files;
3. builds the core and the helper from the base checkout, installs the core in a throwaway [kind](https://kind.sigs.k8s.io/)
   cluster the way the `install` job of `chart.yaml` does (a plain Postgres, the chart from the checkout, the image
   built from the checkout), and registers the pull request as a change;
4. writes the check and the bundle, and deletes the cluster.

So **a pull request that edits `self-gate.yaml`, `tools/selfgate/` or the policy file is gated by `main`'s copy of
them**. The new workflow takes effect only after it merges. The edit itself is a tier 3 change under the policy
below, so it is visible in the check's reasons.

Hardening that goes with the trigger:

- **No secrets, no cluster of anyone's.** The job uses the run's own `GITHUB_TOKEN` and nothing else. The core, its
  database and the registrar's token exist only inside the runner and are gone when it ends. The gate needs no
  other service.
- **Least privilege.** The token is `contents: read`, `pull-requests: read` and `checks: write` (to post the check).
  The workflow-level permissions are empty.
- **The pull request is data.** Titles, commit trailers, branch names, file names and logins are untrusted text. They
  are parsed by `tools/selfgate` (which is tested), cleaned before they reach the check's text, and never put into a
  `run:` script through `${{ }}`. The workflow passes only numbers and commit SHAs, through `env:`.
- **No cache.** `setup-go` does not cache, so a cache written while judging one pull request cannot be read while
  judging another.
- **It cannot go red.** A stage that fails (kind did not start, the image did not build) ends the run with a neutral
  check that says *no decision this time* and names the stage. The job itself stays green.

Dependabot's runs get a read-only token whatever the workflow asks for, so they cannot post a check; the job is
skipped for `dependabot[bot]` and those pull requests carry no `self-gate` check.

## What the change carries

The change is registered like any other, with these fields:

| Field | Where it comes from |
| --- | --- |
| repository, `head`, `base`, pull request number | the pull request |
| `paths` and `linesChanged` | the pull request's changed files (a rename counts both names) |
| tree digest | a SHA-256 over every changed file's status, name and blob SHA, so the change is bound to its content |
| `agent` and the proposer kind `agent` | the `Co-Authored-By:` (also `Assisted-by:`, `Generated-by:`) trailers in the **last paragraph** of the pull request's commit messages, when the address is a coding agent Clearance knows (`internal/vocab`). `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` records the agent `claude-opus-5-5`. With several agents, the one named by most commits is the author and the others are listed |
| none of the above | **human**: proposer kind `person`. A pull request opened by a bot account with no agent trailer is proposer kind `system` |
| proposer | `user:<the pull request's opener>` |
| reviewers | the people whose **latest** review approves (never the opener), and the bots whose check run on the head commit succeeded (an app other than GitHub Actions: a code-review bot's, for one). Carried as the change's `reviewers` check |
| `provenance`, `ci` | `unattested` for an agent author and `not-agent` otherwise; and the verdict of the pull request's other check runs when the gate ran (`pass`, `fail`, or `pending` while some are still running) |

Two limits to read the numbers with. The author is **claimed by the commits**: a commit with no trailer is read as
human, and a trailer can be added or left out by whoever commits. The gate records what the pull request says; it does
not check it. And the checks run in parallel with other CI, so `ci` is usually `pending`, which keeps an agent's
otherwise-tier-1 change at tier 2 until a later run sees the checks pass. Each push (`synchronize`) runs the gate
again.

## The policy

`.github/clearance/policy.yaml` sets the tiers, read from the base branch. It is a repository's
[`clearance.yaml`](gate.md) (it can only add to the core's baseline) with one key of its own:

```yaml
tiers:
  "3":
    paths: [".github/workflows/**", ".github/clearance/**", "tools/selfgate/**", "tools/retry.sh", "tools/install-kind.sh", "tools/chart-install-test/postgres.yaml"]
agentWritten:
  tiers:
    "2":
      paths: ["internal/gate/**", "internal/evidence/**"]
```

`agentWritten` takes the same `tiers.<n>.paths` and means: these paths take this tier **only when an agent wrote the
change**. The helper merges them into `tiers` when the author is an agent, and removes the key before the request is
sent, so the core only ever sees a plain `clearance.yaml`. A human's change under `internal/gate/` is judged by the
baseline alone.

## The evidence bundle

The artifact holds:

| File | What it is |
| --- | --- |
| `packet/` | the [evidence packet](packet.md) of the throwaway core's chain: the records of this registration, with their hashes |
| `request.json`, `response.json` | what was registered and what the core answered |
| `author.json` | who the gate took the author and reviewers to be |
| `verify.txt` | the output of `clearance verify packet` as the run saw it |
| `summary.md` | the check's text |

Check it offline, on a machine that cannot reach anything:

```sh
gh run download <run id> -n self-gate-evidence-<pull request number> -D bundle
clearance verify bundle/packet --no-seen
```

The exit code is 0 when every check passes. It is 2 when nothing failed but something could not be established, and
for this bundle that is expected: the throwaway core has no witnessed ledger, so the checkpoint and witness checks
say *not checkpointed* (see [verifying a packet offline](verify.md)). It is 1 if a record was altered. The packet's
change record names the author: the `agent` is `claude-opus-5-5` for an agent-written pull request and `null` for a
human's, which `selfgate report` checks against `request.json` and says in the summary. The packet holds no proposer name: a human author's login is in `author.json` and `request.json`, which sit beside the packet and outside the evidence `clearance verify` checks, so verification does not vouch for it.

If the packet does not verify, or holds no record of this change, the check's title starts with `evidence did not verify`
and its summary says what `clearance verify` reported (for example, "the packet carries no records"). The conclusion
stays neutral, since the gate only warns, but the result is never shown as a clean tier. The gate waits until the clock is past the second in which it
registered before it builds the packet: a record's time and the packet window's end are both in whole seconds and the
end is exclusive, so a packet built in the same second as the registration would leave the record out.

## Cost

Per run, about **8 minutes of one `ubuntu-latest` runner** (building the core image, creating the kind cluster, a
helm install, the registration and the packet). No model tokens: nothing in the gate calls a model. A newer push to the
same pull request cancels the run in flight. A title or body edit does not: it runs nothing and has a concurrency
group of its own, so it cannot cancel a run that is still deciding.

## Trying it without a pull request

`tools/selfgate/gate.sh` is the whole gate. Its inputs are environment variables (see its header); `FACTS_DIR` points it
at files `collect.sh` already fetched, so it can run on a laptop with `docker` (or podman), `kind`, `helm` and `go`:

```sh
REPO=jfillman/clearance PR_NUMBER=499 tools/selfgate/collect.sh /tmp/facts
REPO=jfillman/clearance PR_NUMBER=499 HEAD_SHA=<head> WORK=/tmp/work FACTS_DIR=/tmp/facts tools/selfgate/gate.sh
```

The helper's tests are `go test ./tools/selfgate`; they run the requests it builds through the core's own parser and
classifier.

## Rollout

Warn only, for a month, from the day the workflow reaches `main`. Then the project's maintainers decide from the numbers
whether anything about it changes. Until then it is never a required check, and no ruleset names it.
