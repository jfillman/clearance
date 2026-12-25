---
summary: "The deployment gate registers each change, tiers it, then holds or clears it; its three commands use different exit codes."
brief: >-
  A CI check or the Argo CD plugin registers a change with the gate. Clearance gives it a tier from 0 to 3, clears
  tiers 0 and 1 by policy when their checks hold, and holds tiers 2 and 3 for people. A held change can be denied,
  expire after 7 days, or be superseded by a new head. A cleared change is applied by Argo CD or Terraform, its
  outcome is reported, and the core signs an attestation. The commands register, hold and clearance-wait share
  exit codes that mean different things, so read each command's own table.
audience: [operate, author]
depth: 2
component: gate
---

# The deployment gate

*Following along? Go back to [step 5](follow-along.md#step-5).*

<figure class="clr-diagram" markdown>
![The gate flow with exit codes: each command's numbers mean different things](../visuals/gate-flow.svg)
<figcaption>Three commands ask the gate about a change. The same exit code does not mean the same thing in each.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
clearance register registers a change from CI and does not wait: 0 cleared, 3 holding, 1 denied or unreachable, 2 bad input. clearance hold registers a Terraform plan and may wait, with the same codes. clearance-wait, the PreSync Job, polls until decided: 0 cleared, 1 denied, expired or superseded, 2 still holding at its deadline, 3 usage error.
</details>
</figure>

## Register a change from CI

**What you do.** Render your app before and after the change into two folders, and register the difference. `--url` is your core's address.

```shell
clearance register --url "$CLEARANCE_URL" --app shop --env prod --cluster prod-1 \
  --before rendered-before/ --after rendered-after/ --check ci=pass --lines-changed 12
echo "exit $?"
```

**What you should see.** The change has an id, a state and a tier. One that waits for people prints:

```text
<id> holding tier 2
exit 3
```

**If you do not.** Exit 0 is good news: the change was cleared. Exit 1 means denied, refused or no answer, and exit 2 means an error in what
you gave it, such as no token: in GitHub Actions give the job `permissions: id-token: write`, elsewhere pass `--token-file`. Add `--dry-run` to see the request without sending it.

**Read more:** [the command and its options](../cli/commands.md#clearance-register-ci-step)

## What it is

The gate answers: **may this change land in this protected environment?** A change is *registered* with a description of
what will be applied (the digest of the rendered manifests, or of a saved Terraform plan). It is tiered
([tiers and approvals](tiers-and-approvals.md)), then **held** for people or **cleared** by policy. Only the cleared
digest may be applied. Each step is a `deploy.*` record in the evidence chain. A target the gate does not protect is
cleared at tier 0 and recorded.

## When you need it

When production changes must pass a rule or a person before they land: Argo CD syncs (through the `clearance-cmp`
plugin and a PreSync wait Job) or Terraform applies (`clearance hold` and `clearance release`).

## What the exit codes mean

| Command | 0 | 3 | 1 | 2 |
|---|---|---|---|---|
| `register` | cleared | holding | denied, refused, unreachable | bad input, no URL or token |
| `hold` | cleared | still holding | denied, refused, unreachable | bad input |
| `clearance-wait` | cleared | usage error | denied, expired, superseded, refused | still holding at the deadline (24 hours), or chain-suspect |

On GitHub Actions, `--repo`, `--head` and the OIDC token come from the job; the `register` action treats exit 3 as a pass,
because the deployment protection rule keeps the deploy job waiting.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **Reading exit codes across commands.** Exit 3 is "holding" for `register` and `hold` but a usage error for
       `clearance-wait`, where 2 is "still holding". Read the table for the command you ran.
    2. **A deployment the gate never saw.** A run for a commit with no registered change is answered with a deny
       ([DG-UNREGISTERED](../e/DG-UNREGISTERED.md)); a registration with a placeholder digest is refused
       ([DG-UNBOUND](../e/DG-UNBOUND.md)). Register first, with the real digest; `clearance register` computes it.
    3. **A change that went stale.** A held change expires after 7 days, a saved Terraform plan after 24 hours (`ttlDays` can only shorten it) and a new
       head supersedes it. The plugin then shows [CMP-REFUSED-EXPIRED](../e/CMP-REFUSED-EXPIRED.md) or
       [CMP-REFUSED-SUPERSEDED](../e/CMP-REFUSED-SUPERSEDED.md): sync the newer commit or clear again.

## Go deeper

- [The deployment gate, in full](../gate.md) and [the change description](../change-description.md)
- [The Argo CD plugin guide](../install-argocd-plugin.md) and [the Terraform gate](../terraform-gate.md)
- [The person CLI](../cli.md) and [the quickstart](../quickstart-kind.md)
- [Error and refusal codes](../e/index.md)
