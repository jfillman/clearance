---
summary: "Find a Clearance problem's cause from what you see: a stuck sync, a held change, a refused call, a core that will not start."
brief: >-
  Start from what you see. A sync that will not go shows a code beginning CMP- in Argo CD's ComparisonError. A
  held change waits for people: find who in the inbox. A refused agent call carries a rule id such as R006 and a
  hint. A core that is unreachable holds tiers 2 and 3 and, by default, allows and records tiers 0 and 1. A core that will not
  start has a second writer, a chain that does not verify, or a schema newer than it. Every code has a page at /e/
  with its meaning, cause and fix.
audience: [operate]
depth: 2
component: overview
---

# Troubleshooting by symptom

<figure class="clr-diagram" markdown>
![Outage behaviour by tier: what each tier does while the core is unreachable](../visuals/outage.svg)
<figcaption>When the core cannot be reached, the tier decides: by default tiers 0 and 1 allow and record, and tiers 2 and 3 hold.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
While a provider cannot reach the core, the outage policy decides by tier. The baseline lets tiers 0 and 1 through and records them, and holds tiers 2 and 3 and any tier it cannot know. A change's own outage setting or the repository's clearance.yaml may tighten this, holding tiers 0 and 1 too. In the Argo CD plugin, anything not cleared and cached is an outage hold, CMP-REFUSED-OUTAGE-HOLD, and nothing syncs.
</details>
</figure>

## Read the code first

**What you do.** Ask Argo CD what is wrong with your Application. Here it is named `shop`.

```shell
kubectl -n argocd get application shop -o jsonpath='{.status.conditions[?(@.type=="ComparisonError")].message}'
```

**What you should see.** A message with a stable code in it, such as:

```text
...CMP-REFUSED-OUTAGE-HOLD: ...
```

**If you do not.** With no message, the change may be waiting for people: run `clearance inbox`. For anything else, find what you see in the
table below.

**Read more:** [every code, its cause and its fix](../e/index.md)

## What it is

A table from what you see to the usual cause, with the page that explains it. Codes are the stable part: search
[the code index](../e/index.md) for any code you are shown.

## When you need it

When a sync, a clear, a call, a start or a verify does not do what you expected.

## From what you see to the cause

| You see | Usual cause | Next |
|---|---|---|
| `CMP-REFUSED-DENIED`, `-EXPIRED`, `-SUPERSEDED` | the change was denied, expired, or replaced | [CMP-REFUSED-DENIED](../e/CMP-REFUSED-DENIED.md); open the `hold:` link |
| `CMP-REFUSED-OUTAGE-HOLD` | core unreachable, nothing cleared | [CMP-REFUSED-OUTAGE-HOLD](../e/CMP-REFUSED-OUTAGE-HOLD.md) |
| A change waits | it needs people | `clearance inbox`; [tiers](tiers-and-approvals.md) |
| 403 or 409 on clear | proposer, same person, no owner | [DG-PROPOSER](../e/DG-PROPOSER.md), [DG-NO-OWNER](../e/DG-NO-OWNER.md) |
| 401 on a write | sign-in too old | [DG-AUTH-NOT-FRESH](../e/DG-AUTH-NOT-FRESH.md); `clearance login` |
| Agent call denied | a policy rule | [R006](../e/R006.md) and the `hint` |
| `register` exits 1, 2 or 3 | denied, bad input, holding | [the gate](the-deployment-gate.md) |
| Core exits at start | second writer, bad chain, newer schema | [installing](installing.md), [upgrading](upgrading.md) |
| `/readyz` is 503 | verifying the chain, or chain-suspect | `/readyz` body says which |
| `clearance verify` exits 2 | something not established | [evidence](evidence-and-packets.md) |

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **Working around a deny.** A deny fails closed on purpose. Change the call or the change; do not retry it.
       [R000](../e/R000.md) is a platform fault and is reported, not bypassed.
    2. **Expecting an outage to let everything through.** By default tiers 0 and 1 allow and record, and tiers 2 and 3 wait until
       the core is back. A change's `outage` setting or the repository's `clearance.yaml` can make tiers 0 and 1 hold.
    3. **Clearing a chain-suspect core without looking.** `/readyz` answering `chain-suspect` means a record failed
       verification. Investigate, then `clearance chain clear-suspect --dsn ... --reason ...`; a restart does not clear it.

## Go deeper

- [The Argo CD plugin guide](../install-argocd-plugin.md)
- [Operator runbook for the Kubernetes collector](../observe-k8s-runbook.md)
- [Backup, restore and the support bundle](../backup.md) for a support case
